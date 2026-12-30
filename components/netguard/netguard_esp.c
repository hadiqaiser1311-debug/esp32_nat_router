/* NVS, locking, clock, console command and packet glue.
 * SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_console.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "netguard_esp.h"
#include "netguard_internal.h"
#include "router_config.h"
#include "wifi_config.h"

static const char *TAG = "netguard";

static SemaphoreHandle_t s_lock;
static ng_t *s_g;               /* allocated on first use */
static volatile bool s_active;  /* hot path fast exit */

#define LOCK()   xSemaphoreTake(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_lock)

/* caller holds the lock. Calendar conversion is too slow to repeat for every
 * packet, so it is refreshed once per second. */
static void get_now(ng_now_t *n) {
    static ng_now_t cached;
    static uint64_t cached_at;
    uint64_t ms = (uint64_t)(esp_timer_get_time() / 1000);
    if (cached_at && ms - cached_at < 1000) {
        *n = cached;
        n->ms = ms;
        return;
    }
    memset(n, 0, sizeof(*n));
    n->ms = ms;
    time_t t = time(NULL);
    if (t > 1700000000) {
        struct tm tm;
        localtime_r(&t, &tm);
        n->time_valid = true;
        n->wday = (uint8_t)tm.tm_wday;
        n->minute = (uint16_t)(tm.tm_hour * 60 + tm.tm_min);
        n->day = (uint32_t)(tm.tm_year * 400 + tm.tm_yday) + 1;
    } else {
        n->day = (uint32_t)(n->ms / 86400000ULL) + 1;
    }
    cached = *n;
    cached_at = ms;
}

/* caller holds the lock */
static ng_t *state(void) {
    if (!s_g) {
        s_g = malloc(sizeof(*s_g));
        if (!s_g) return NULL;
        ng_init(s_g);
    }
    s_g->ap_ip = my_ap_ip;
    s_g->ap_mask = htonl(0xFFFFFF00);
    int port = 80;
    get_config_param_int("web_port", &port);
    s_g->web_port = (uint16_t)port;
    return s_g;
}

/* caller holds the lock */
static esp_err_t persist(void) {
    ng_t *g = s_g;
    esp_err_t err = ESP_OK;
    if (g->dirty) {
        err = set_config_param_blob("ng_cfg", &g->cfg, sizeof(g->cfg));
        if (err == ESP_OK) g->dirty = false;
    }
    if (err == ESP_OK && g->list_dirty) {
        if (g->nhashes) {
            err = set_config_param_blob("ng_list", g->hashes, g->nhashes * sizeof(uint32_t));
        } else {
            nvs_handle_t h;
            err = nvs_open(PARAM_NAMESPACE, NVS_READWRITE, &h);
            if (err == ESP_OK) {
                err = nvs_erase_key(h, "ng_list");
                if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
                if (err == ESP_OK) err = nvs_commit(h);
                nvs_close(h);
            }
        }
        if (err == ESP_OK) g->list_dirty = false;
    }
    s_active = ng_is_active(g);
    return err;
}

static void *read_blob(nvs_handle_t h, const char *key, size_t *len) {
    if (nvs_get_blob(h, key, NULL, len) != ESP_OK || *len == 0) return NULL;
    void *p = malloc(*len);
    if (p && nvs_get_blob(h, key, p, len) != ESP_OK) { free(p); p = NULL; }
    return p;
}

static void load(void) {
    nvs_handle_t h;
    if (nvs_open(PARAM_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return;
    size_t clen = 0, llen = 0;
    void *cfg = read_blob(h, "ng_cfg", &clen);
    void *list = read_blob(h, "ng_list", &llen);
    nvs_close(h);
    if ((cfg || list) && state()) {
        if (cfg && !ng_load_config(s_g, cfg, clen)) ESP_LOGW(TAG, "stored settings ignored (bad format)");
        if (list && !ng_load_hashes(s_g, list, llen)) ESP_LOGW(TAG, "stored blocklist ignored");
        s_active = ng_is_active(s_g);
    }
    free(cfg);
    free(list);
}

/* my_ap_ip is set after init on some paths, so refresh it per packet */
static inline void refresh_ip(void) { s_g->ap_ip = my_ap_ip; }

bool netguard_ap_input(struct pbuf *p, struct netif *netif, netif_linkoutput_fn tx) {
    if (!s_active || p == NULL) return false;
    const uint8_t *f = p->payload;
    size_t len = p->len;
    uint8_t *copy = NULL;
    /* a chained DNS-sized frame must be parsed as one piece */
    if (p->next && p->tot_len <= 1600) {
        copy = malloc(p->tot_len);
        if (copy) {
            pbuf_copy_partial(p, copy, p->tot_len, 0);
            f = copy;
            len = p->tot_len;
        }
    }
    static uint8_t scratch[NG_REPLY_MAX];    /* protected by the lock */
    struct pbuf *r = NULL;
    ng_now_t now;
    size_t rlen = 0;
    LOCK();
    get_now(&now);
    refresh_ip();
    ng_verdict_t v = ng_from_client(s_g, f, len, p->tot_len, &now, scratch, &rlen);
    if (v == NG_REPLY) {
        r = pbuf_alloc(PBUF_RAW, (u16_t)rlen, PBUF_RAM);
        if (r) memcpy(r->payload, scratch, rlen);
    }
    UNLOCK();
    free(copy);
    if (r) {
        if (tx) tx(netif, r);
        pbuf_free(r);
    }
    return v != NG_PASS;
}

bool netguard_ap_output(struct pbuf *p) {
    if (!s_active || p == NULL) return false;
    const uint8_t *f = p->payload;
    size_t len = p->len;
    uint8_t *copy = NULL;
    if (p->next && p->tot_len <= 1600) {
        copy = malloc(p->tot_len);
        if (copy) {
            pbuf_copy_partial(p, copy, p->tot_len, 0);
            f = copy;
            len = p->tot_len;
        }
    }
    ng_now_t now;
    LOCK();
    get_now(&now);
    refresh_ip();
    ng_verdict_t v = ng_to_client(s_g, f, len, p->tot_len, &now);
    UNLOCK();
    free(copy);
    return v != NG_PASS;
}

/* Magic packet to the AP subnet broadcast address */
static int send_wol(const uint8_t *mac) {
    uint8_t pkt[102];
    memset(pkt, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i * 6, mac, 6);
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return 1;
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
    struct sockaddr_in to = {
        .sin_family = AF_INET,
        .sin_port = htons(9),
        .sin_addr.s_addr = my_ap_ip | htonl(0x000000FF),
    };
    int n = sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&to, sizeof(to));
    close(s);
    return n == sizeof(pkt) ? 0 : 1;
}

/* Output is collected under the lock and delivered after it is released: the
 * SSH console sends over TCP, which must not happen while packets wait. */
typedef struct { char *buf; size_t len, cap; } sink_t;

static void collect(void *ctx, const char *text) {
    sink_t *s = ctx;
    size_t n = strlen(text);
    if (s->len + n + 1 > s->cap) {
        size_t cap = s->cap + n + 512;
        char *b = realloc(s->buf, cap);
        if (!b) return;
        s->buf = b;
        s->cap = cap;
    }
    memcpy(s->buf + s->len, text, n + 1);
    s->len += n;
}

int netguard_command(int argc, char **argv, ng_out_t out, void *ctx) {
    if (argc == 2 && strcmp(argv[0], "wol") == 0) {
        uint8_t mac[6];
        if (!ng_parse_mac(argv[1], mac)) { out(ctx, "Error: invalid MAC\n"); return 1; }
        int rc = send_wol(mac);
        out(ctx, rc ? "Error: send failed\n" : "Magic packet sent\n");
        return rc;
    }
    if (!s_lock) return 1;
    sink_t sink = {0};
    ng_now_t now;
    int rc = 1;
    LOCK();
    get_now(&now);
    ng_t *g = state();
    if (g) {
        rc = ng_command(g, argc, argv, &now, collect, &sink);
        if (persist() != ESP_OK) {
            collect(&sink, "Warning: could not save to flash (NVS full?)\n");
            rc = 1;
        }
    } else {
        collect(&sink, "Error: out of memory\n");
    }
    UNLOCK();
    if (sink.buf) out(ctx, sink.buf);
    free(sink.buf);
    return rc;
}

bool netguard_import_begin(void) {
    if (!s_lock) return false;
    LOCK();
    ng_t *g = state();
    if (g) ng_import_begin(g);
    UNLOCK();
    return g != NULL;
}

void netguard_import_line(const char *line) {
    LOCK();
    if (s_g) ng_import_line(s_g, line);
    UNLOCK();
}

/* caller holds the lock: replace the in-memory list with the stored one */
static void reload_list(void) {
    ng_free(s_g);
    nvs_handle_t h;
    if (nvs_open(PARAM_NAMESPACE, NVS_READONLY, &h) == ESP_OK) {
        size_t len = 0;
        void *list = read_blob(h, "ng_list", &len);
        nvs_close(h);
        if (list) ng_load_hashes(s_g, list, len);
        free(list);
    }
    s_g->list_dirty = false;
    s_active = ng_is_active(s_g);
}

int netguard_import_end(void) {
    LOCK();
    int n = -1;
    if (s_g) {
        ng_import_end(s_g);
        n = s_g->nhashes;
        if (n == 0) reload_list();
        else if (persist() != ESP_OK) n = -1;
    }
    UNLOCK();
    return n;
}

void netguard_import_abort(void) {
    LOCK();
    if (s_g) reload_list();
    UNLOCK();
}

uint32_t netguard_flags(void) {
    uint32_t f = 0;
    if (s_lock) {
        LOCK();
        if (s_g) f = s_g->cfg.flags;
        UNLOCK();
    }
    return f;
}

void netguard_stats_json(char *buf, size_t len) {
    unsigned long total = 0, blocked = 0, local = 0, drops = 0;
    unsigned imported = 0;
    if (s_lock) {
        LOCK();
        if (s_g) {
            total = s_g->dns_total;
            blocked = s_g->dns_blocked;
            local = s_g->dns_local;
            imported = s_g->nhashes;
            for (int i = 0; i < NG_D_COUNT; i++) drops += s_g->drops[i];
        }
        UNLOCK();
    }
    snprintf(buf, len, "{\"dns_total\":%lu,\"dns_blocked\":%lu,\"dns_local\":%lu,"
             "\"imported\":%u,\"dropped\":%lu,\"active\":%s}",
             total, blocked, local, imported, drops, s_active ? "true" : "false");
}

static void console_out(void *ctx, const char *text) {
    (void)ctx;
    fputs(text, stdout);
}

static int guard_cmd(int argc, char **argv) {
    return netguard_command(argc - 1, argv + 1, console_out, NULL);
}

void netguard_init(void) {
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return;
    LOCK();
    load();
    UNLOCK();
    const esp_console_cmd_t cmd = {
        .command = "guard",
        .help = "Ad blocking, parental controls and client protection ('guard help')",
        .hint = NULL,
        .func = &guard_cmd,
    };
    ESP_ERROR_CHECK(esp_console_cmd_register(&cmd));
}
