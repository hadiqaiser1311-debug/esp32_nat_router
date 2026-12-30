/* NetGuard packet and DNS engine. SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netguard_internal.h"

#define ETH_HLEN   14
#define ET_IPV4    0x0800
#define ET_ARP     0x0806
#define ET_IPV6    0x86DD
#define P_ICMP     1
#define P_TCP      6
#define P_UDP      17

#define QT_A       1
#define QT_AAAA    28
#define QT_ANY     255

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
/* IPv4 addresses are kept in memory order, like lwIP's ip4_addr_t.addr */
static uint32_t rdip(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

void ng_init(ng_t *g) {
    memset(g, 0, sizeof(*g));
    g->cfg.magic = NG_CFG_MAGIC;
    g->web_port = 80;
}

void ng_free(ng_t *g) {
    free(g->hashes);
    g->hashes = NULL;
    g->nhashes = 0;
}

/* A blob from NVS or a config import is untrusted: terminate every string */
bool ng_load_config(ng_t *g, const void *blob, size_t len) {
    if (!blob || len != sizeof(ng_config_t)) return false;
    uint32_t magic;
    memcpy(&magic, blob, 4);
    if (magic != NG_CFG_MAGIC) return false;
    memcpy(&g->cfg, blob, len);
    ng_config_t *c = &g->cfg;
    for (int i = 0; i < NG_MAX_BLOCK; i++) c->block[i][NG_NAME_LEN - 1] = 0;
    for (int i = 0; i < NG_MAX_ALLOW; i++) c->allow[i][NG_NAME_LEN - 1] = 0;
    for (int i = 0; i < NG_MAX_KEYWORDS; i++) c->keyword[i][NG_WORD_LEN - 1] = 0;
    for (int i = 0; i < NG_MAX_TLDS; i++) c->tld[i][NG_WORD_LEN - 1] = 0;
    for (int i = 0; i < NG_MAX_LOCAL; i++) c->local[i].name[NG_NAME_LEN - 1] = 0;
    return true;
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

bool ng_load_hashes(ng_t *g, const void *blob, size_t len) {
    if (!blob || len == 0 || len % 4 || len / 4 > NG_MAX_HASHES) return false;
    uint32_t *h = malloc(len);
    if (!h) return false;
    memcpy(h, blob, len);
    qsort(h, len / 4, 4, cmp_u32);
    free(g->hashes);
    g->hashes = h;
    g->nhashes = (uint16_t)(len / 4);
    return true;
}

bool ng_is_active(const ng_t *g) {
    const ng_config_t *c = &g->cfg;
    if (c->flags || c->dns_rate || c->conn_rate || c->kbps_all || c->dns_lock ||
        c->bedtime.days || g->nhashes || g->pause_all_until) return true;
    for (int i = 0; i < NG_MAX_POLICIES; i++) if (c->policy[i].used) return true;
    for (int i = 0; i < NG_MAX_LOCAL; i++) if (c->local[i].name[0]) return true;
    for (int i = 0; i < NG_MAX_BLOCK; i++) if (c->block[i][0]) return true;
    for (int i = 0; i < NG_MAX_KEYWORDS; i++) if (c->keyword[i][0]) return true;
    for (int i = 0; i < NG_MAX_TLDS; i++) if (c->tld[i][0]) return true;
    for (int i = 0; i < NG_MAX_CLIENTS; i++)
        if (g->clients[i].used && g->clients[i].pause_until) return true;
    return false;
}

/* ---- names ---- */

uint32_t ng_hash(const char *s) {            /* FNV-1a */
    uint32_t h = 2166136261u;
    while (*s) { h ^= (uint8_t)*s++; h *= 16777619u; }
    return h;
}

/* Lower-cases, strips one trailing dot, rejects anything not a host name */
bool ng_valid_domain(const char *in, char *out, size_t outlen) {
    size_t n = strlen(in);
    if (n && in[n - 1] == '.') n--;
    if (n == 0 || n > 253 || n >= outlen) return false;
    size_t label = 0;
    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c == '.') {
            if (label == 0) return false;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            if (++label > 63) return false;
        } else return false;
        out[i] = c;
    }
    out[n] = 0;
    return label > 0;
}

bool ng_suffix_match(const char *domain, const char *entry) {
    size_t d = strlen(domain), e = strlen(entry);
    if (e == 0 || e > d) return false;
    if (strcmp(domain + d - e, entry) != 0) return false;
    return d == e || domain[d - e - 1] == '.';
}

static bool allowed(const ng_t *g, const char *domain) {
    for (int i = 0; i < NG_MAX_ALLOW; i++)
        if (g->cfg.allow[i][0] && ng_suffix_match(domain, g->cfg.allow[i])) return true;
    return false;
}

static bool hash_listed(const ng_t *g, const char *domain) {
    if (!g->nhashes) return false;
    for (const char *p = domain; p; ) {
        uint32_t h = ng_hash(p);
        if (bsearch(&h, g->hashes, g->nhashes, 4, cmp_u32)) return true;
        p = strchr(p, '.');
        if (p) p++;
    }
    return false;
}

const char *ng_block_reason(const ng_t *g, const char *domain, uint64_t ms) {
    if (g->snooze_until > ms) return NULL;
    if (allowed(g, domain)) return NULL;
    for (int i = 0; i < NG_MAX_BLOCK; i++)
        if (g->cfg.block[i][0] && ng_suffix_match(domain, g->cfg.block[i])) return "blocklist";
    for (int i = 0; i < NG_MAX_TLDS; i++)
        if (g->cfg.tld[i][0] && ng_suffix_match(domain, g->cfg.tld[i])) return "tld";
    for (int i = 0; i < NG_MAX_KEYWORDS; i++)
        if (g->cfg.keyword[i][0] && strstr(domain, g->cfg.keyword[i])) return "keyword";
    if (NG_FLAG(g, NG_F_PUNYCODE) &&
        (strncmp(domain, "xn--", 4) == 0 || strstr(domain, ".xn--"))) return "punycode";
    const char *r = ng_builtin_match(g, domain);
    if (r) return r;
    /* imported list is part of ad blocking */
    if (NG_FLAG(g, NG_F_ADBLOCK) && hash_listed(g, domain)) return "imported";
    return NULL;
}

/* ---- import ---- */

void ng_import_begin(ng_t *g) {
    ng_free(g);
    g->list_dirty = true;
}

bool ng_import_line(ng_t *g, const char *line) {
    char tok[2][256] = {{0}};
    int nt = 0;
    const char *p = line;
    while (nt < 2) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#' || *p == '!' || *p == '\r' || *p == '\n') break;
        size_t n = strcspn(p, " \t\r\n#");
        /* "site##.class", "site#@#.class": page element filters, not domains */
        if (p[n] == '#' && (p[n + 1] == '#' || p[n + 1] == '@' || p[n + 1] == '?' || p[n + 1] == '$'))
            return false;
        if (n >= sizeof(tok[0])) return false;
        memcpy(tok[nt++], p, n);
        p += n;
    }
    if (nt == 0) return false;
    char *name = tok[0];
    uint32_t ip;
    if (nt == 2) {                       /* hosts format: "0.0.0.0 name" */
        if (!ng_parse_ip(tok[0], &ip) && strcmp(tok[0], "::") && strcmp(tok[0], "::1")) return false;
        name = tok[1];
    } else if (strncmp(name, "||", 2) == 0) {
        name += 2;
        size_t n = strlen(name);
        if (n == 0 || name[n - 1] != '^') return false;   /* rules with options: skip */
        name[n - 1] = 0;
    }
    char d[256];
    if (!ng_valid_domain(name, d, sizeof(d))) return false;
    if (!strchr(d, '.') || ng_parse_ip(d, &ip) || strcmp(d, "localhost.localdomain") == 0) return false;
    if (g->nhashes >= NG_MAX_HASHES) return false;
    if ((g->nhashes % 128) == 0) {
        uint32_t *h = realloc(g->hashes, (g->nhashes + 128) * sizeof(uint32_t));
        if (!h) return false;
        g->hashes = h;
    }
    g->hashes[g->nhashes++] = ng_hash(d);
    g->list_dirty = true;
    return true;
}

void ng_import_end(ng_t *g) {
    if (!g->nhashes) return;
    qsort(g->hashes, g->nhashes, 4, cmp_u32);
    uint16_t w = 1;
    for (uint16_t r = 1; r < g->nhashes; r++)
        if (g->hashes[r] != g->hashes[w - 1]) g->hashes[w++] = g->hashes[r];
    g->nhashes = w;
}

/* ---- state ---- */

void ng_event(ng_t *g, uint64_t ms, const char *what, const uint8_t *mac) {
    ng_event_t *e = &g->events[g->event_count++ % NG_EVENTS];
    e->secs = (uint32_t)(ms / 1000);
    if (mac)
        snprintf(e->text, sizeof(e->text), "%.40s %02x:%02x:%02x:%02x:%02x:%02x",
                 what, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    else
        snprintf(e->text, sizeof(e->text), "%s", what);
}

ng_policy_t *ng_policy_find(ng_t *g, const uint8_t *mac) {
    for (int i = 0; i < NG_MAX_POLICIES; i++)
        if (g->cfg.policy[i].used && memcmp(g->cfg.policy[i].mac, mac, 6) == 0)
            return &g->cfg.policy[i];
    return NULL;
}

ng_client_t *ng_client_get(ng_t *g, const uint8_t *mac, uint64_t ms) {
    ng_client_t *victim = NULL;
    for (int i = 0; i < NG_MAX_CLIENTS; i++) {
        ng_client_t *c = &g->clients[i];
        if (c->used && memcmp(c->mac, mac, 6) == 0) { c->last_ms = ms; return c; }
    }
    /* Free slot, else the least recently seen one without a timed pause */
    for (int i = 0; i < NG_MAX_CLIENTS; i++) {
        ng_client_t *c = &g->clients[i];
        if (!c->used) { victim = c; break; }
        if (c->pause_until > ms) continue;
        if (!victim || c->last_ms < victim->last_ms) victim = c;
    }
    if (!victim) victim = &g->clients[0];
    memset(victim, 0, sizeof(*victim));
    victim->used = 1;
    memcpy(victim->mac, mac, 6);
    victim->last_ms = ms;
    victim->tokens = -1;    /* bucket not started */
    return victim;
}

static bool in_window(const ng_sched_t *s, const ng_now_t *now) {
    if (!s->days || !now->time_valid || s->start == s->end) return false;
    if (s->start < s->end)
        return (s->days >> now->wday & 1) && now->minute >= s->start && now->minute < s->end;
    /* crosses midnight: the day bit refers to the evening it starts */
    if (now->minute >= s->start) return s->days >> now->wday & 1;
    if (now->minute < s->end) return s->days >> ((now->wday + 6) % 7) & 1;
    return false;
}

/* Token bucket: returns false if the frame must be dropped */
static bool take(int32_t *tokens, uint64_t *last, uint32_t kbps, size_t bytes, uint64_t ms) {
    uint32_t per_sec = kbps * 125u;                 /* bytes per second */
    int32_t burst = per_sec > 6000 ? (int32_t)per_sec : 6000;
    if (*tokens < 0) { *tokens = burst; *last = ms; }
    uint64_t dt = ms - *last;
    if (dt > 10000) dt = 10000;
    uint64_t add = (uint64_t)per_sec * dt / 1000;
    if (add) {                                      /* keep the remainder otherwise */
        uint64_t t = (uint64_t)*tokens + add;
        *tokens = t > (uint64_t)burst ? burst : (int32_t)t;
        *last = ms;
    }
    if (*tokens < (int32_t)bytes) return false;
    *tokens -= (int32_t)bytes;
    return true;
}

static ng_verdict_t drop(ng_t *g, int reason) {
    g->drops[reason]++;
    return NG_DROP;
}

static bool private_ip(uint32_t ip) {
    const uint8_t *b = (const uint8_t *)&ip;
    return b[0] == 10 || b[0] == 127 || (b[0] == 172 && (b[1] & 0xF0) == 16) ||
           (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
           (b[0] == 100 && (b[1] & 0xC0) == 64);
}

static bool in_ap_net(const ng_t *g, uint32_t ip) {
    return g->ap_mask && (ip & g->ap_mask) == (g->ap_ip & g->ap_mask);
}

static bool multicast_or_bcast(uint32_t ip) {
    const uint8_t *b = (const uint8_t *)&ip;
    return b[0] >= 224;
}

/* Counts internet traffic against block rules, quota and speed limits.
 * Returns -1 to let it through, else a drop reason. */
static int meter(ng_t *g, const uint8_t *mac, size_t total, const ng_now_t *now) {
    ng_policy_t *p = ng_policy_find(g, mac);
    ng_client_t *c = ng_client_get(g, mac, now->ms);
    bool admin = p && (p->flags & NG_P_ADMIN);

    if (p && (p->flags & NG_P_PAUSED)) return NG_D_PAUSED;
    if (c->pause_until) {
        if (now->ms < c->pause_until) return NG_D_PAUSED;
        c->pause_until = 0;
    }
    if (!admin) {
        if (NG_FLAG(g, NG_F_PAUSE_ALL)) return NG_D_PAUSED;
        if (g->pause_all_until) {
            if (now->ms < g->pause_all_until) return NG_D_PAUSED;
            g->pause_all_until = 0;
        }
        if (in_window(&g->cfg.bedtime, now)) return NG_D_SCHEDULE;
    }
    if (p && in_window(&p->sched, now)) return NG_D_SCHEDULE;

    if (c->day != now->day) { c->day = now->day; c->day_bytes = 0; }
    if (p && p->quota_mb && c->day_bytes >= (uint64_t)p->quota_mb * 1048576u) return NG_D_QUOTA;

    if (p && p->kbps && !take(&c->tokens, &c->token_ms, p->kbps, total, now->ms)) return NG_D_SPEED;
    if (g->cfg.kbps_all) {
        if (!g->all_token_ms) g->all_tokens = -1;
        if (!take(&g->all_tokens, &g->all_token_ms, g->cfg.kbps_all, total, now->ms ? now->ms : 1))
            return NG_D_SPEED;
    }
    c->day_bytes += total;
    return -1;
}

/* ---- DNS ---- */

/* Parse the single question of a query/response. Returns offset past it, or 0 */
static size_t dns_question(const uint8_t *d, size_t len, char *name, size_t namelen, uint16_t *qtype) {
    if (len < 12 || rd16(d + 4) != 1) return 0;
    size_t o = 12, w = 0;
    for (;;) {
        if (o >= len) return 0;
        uint8_t l = d[o++];
        if (l == 0) break;
        if (l > 63 || o + l > len || w + l + 2 > namelen) return 0;
        if (w) name[w++] = '.';
        for (uint8_t i = 0; i < l; i++) {
            char ch = (char)d[o++];
            if (ch >= 'A' && ch <= 'Z') ch += 32;
            /* a dot or NUL inside a label must not fake a different name */
            if (ch == '.' || ch == 0 || (uint8_t)ch < 33 || (uint8_t)ch > 126) ch = '?';
            name[w++] = ch;
        }
    }
    if (o + 4 > len) return 0;
    name[w] = 0;
    *qtype = rd16(d + o);
    return o + 4;
}

static uint32_t sum16(uint32_t s, const uint8_t *p, size_t n) {
    for (size_t i = 0; i + 1 < n; i += 2) s += rd16(p + i);
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    return s;
}
static uint16_t fold(uint32_t s) {
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

/* Build a full Ethernet/IPv4/UDP DNS answer to the query in f */
static size_t dns_reply(const uint8_t *f, const uint8_t *ip, const uint8_t *udp,
                        const uint8_t *dns, size_t qend, uint8_t rcode,
                        uint16_t atype, const uint8_t *rdata, uint16_t rdlen, uint8_t *out) {
    size_t anslen = rdata ? 12u + rdlen : 0;
    size_t dnslen = qend + anslen;
    size_t total = ETH_HLEN + 20 + 8 + dnslen;
    if (total > NG_REPLY_MAX) return 0;
    memset(out, 0, total);
    memcpy(out, f + 6, 6);
    memcpy(out + 6, f, 6);
    wr16(out + 12, ET_IPV4);
    uint8_t *oip = out + ETH_HLEN, *oudp = oip + 20, *od = oudp + 8;
    oip[0] = 0x45;
    wr16(oip + 2, (uint16_t)(20 + 8 + dnslen));
    oip[8] = 64;
    oip[9] = P_UDP;
    memcpy(oip + 12, ip + 16, 4);
    memcpy(oip + 16, ip + 12, 4);
    wr16(oip + 10, fold(sum16(0, oip, 20)));
    memcpy(oudp, udp + 2, 2);
    memcpy(oudp + 2, udp, 2);
    wr16(oudp + 4, (uint16_t)(8 + dnslen));
    memcpy(od, dns, qend);
    od[2] = 0x80 | (dns[2] & 0x01);        /* response, copy RD */
    od[3] = 0x80 | rcode;                  /* RA */
    wr16(od + 6, rdata ? 1 : 0);
    wr16(od + 8, 0);
    wr16(od + 10, 0);
    if (rdata) {
        uint8_t *a = od + qend;
        a[0] = 0xC0; a[1] = 0x0C;
        wr16(a + 2, atype);
        wr16(a + 4, 1);
        wr16(a + 8, 60);                   /* TTL (upper half stays 0) */
        wr16(a + 10, rdlen);
        memcpy(a + 12, rdata, rdlen);
    }
    uint32_t s = sum16(0, oip + 12, 8) + P_UDP + (uint32_t)(8 + dnslen);
    uint16_t ck = fold(sum16(s, oudp, 8 + dnslen));
    wr16(oudp + 6, ck ? ck : 0xFFFF);
    return total;
}

static void record_query(ng_t *g, const uint8_t *mac, const char *name, uint16_t qtype,
                         bool blocked, uint64_t ms) {
    ng_log_t *e = &g->log[g->log_count++ % NG_LOG];
    e->secs = (uint32_t)(ms / 1000);
    memcpy(e->mac3, mac + 3, 3);
    e->blocked = blocked;
    e->qtype = qtype;
    snprintf(e->name, sizeof(e->name), "%.47s", name);
    if (!blocked) return;
    /* "space saving" top-N: replace the smallest and inherit its count */
    ng_top_t *min = &g->top[0];
    for (int i = 0; i < NG_TOP; i++) {
        if (strncmp(g->top[i].name, name, NG_NAME_LEN - 1) == 0) { g->top[i].count++; return; }
        if (g->top[i].count < min->count) min = &g->top[i];
    }
    snprintf(min->name, sizeof(min->name), "%.47s", name);
    min->count++;
}

/* Handle a client DNS query. Returns NG_PASS to forward it unchanged. */
static ng_verdict_t dns_query(ng_t *g, const uint8_t *f, const uint8_t *ip, const uint8_t *udp,
                              size_t udplen, const ng_now_t *now, uint8_t *reply, size_t *reply_len) {
    const uint8_t *d = udp + 8;
    size_t dlen = udplen - 8;
    const uint8_t *mac = f + 6;
    if (g->cfg.dns_lock && rdip(ip + 16) != g->cfg.dns_lock) return drop(g, NG_D_DNSLOCK);

    ng_client_t *c = ng_client_get(g, mac, now->ms);
    if (g->cfg.dns_rate) {
        if (now->ms - c->dns_win_ms >= 1000) { c->dns_win_ms = now->ms; c->dns_win = 0; }
        if (c->dns_win >= g->cfg.dns_rate) return drop(g, NG_D_DNSRATE);
        c->dns_win++;
    }

    if (dlen < 12 || (d[2] & 0xF8) != 0) return NG_PASS;     /* not a plain query */
    char name[254];
    uint16_t qtype;
    size_t qend = dns_question(d, dlen, name, sizeof(name), &qtype);
    if (!qend) return NG_PASS;

    g->dns_total++;
    c->dns_total++;
    static const uint8_t zero[16];

    for (int i = 0; i < NG_MAX_LOCAL; i++) {
        const ng_local_t *l = &g->cfg.local[i];
        if (!l->name[0] || strcmp(l->name, name) != 0) continue;
        bool a = qtype == QT_A || qtype == QT_ANY;
        *reply_len = dns_reply(f, ip, udp, d, qend, 0, QT_A,
                               a ? (const uint8_t *)&l->ip : NULL, 4, reply);
        if (!*reply_len) return NG_PASS;
        g->dns_local++;
        record_query(g, mac, name, qtype, false, now->ms);
        return NG_REPLY;
    }

    const ng_policy_t *p = ng_policy_find(g, mac);
    const char *why = NULL;
    if (!(p && (p->flags & NG_P_BYPASS))) {
        why = ng_block_reason(g, name, now->ms);
        if (!why && qtype == QT_ANY && NG_FLAG(g, NG_F_NOANY)) why = "any";
    }
    record_query(g, mac, name, qtype, why != NULL, now->ms);
    if (!why) return NG_PASS;

    uint8_t rcode = 0;
    const uint8_t *rdata = NULL;
    uint16_t rdlen = 0;
    /* The DoH canary only works with NXDOMAIN */
    if (g->cfg.mode == NG_MODE_NXDOMAIN || strcmp(name, "use-application-dns.net") == 0) rcode = 3;
    else if (qtype == QT_A) { rdata = zero; rdlen = 4; }
    else if (qtype == QT_AAAA) { rdata = zero; rdlen = 16; }
    *reply_len = dns_reply(f, ip, udp, d, qend, rcode, qtype, rdata, rdlen, reply);
    g->dns_blocked++;
    c->dns_blocked++;
    return *reply_len ? NG_REPLY : NG_DROP;    /* never forward a blocked name */
}

static size_t skip_name(const uint8_t *d, size_t len, size_t o) {
    while (o < len) {
        uint8_t l = d[o];
        if (l == 0) return o + 1;
        if ((l & 0xC0) == 0xC0) return o + 2 <= len ? o + 2 : 0;
        if (l > 63) return 0;
        o += l + 1u;
    }
    return 0;
}

/* True if an upstream answer points a public name at a private address */
static bool is_rebind(ng_t *g, const uint8_t *d, size_t len) {
    char name[254];
    uint16_t qtype;
    if (len < 12 || !(d[2] & 0x80)) return false;
    size_t o = dns_question(d, len, name, sizeof(name), &qtype);
    if (!o) return false;
    if (allowed(g, name) || !strchr(name, '.') || ng_suffix_match(name, "local") ||
        ng_suffix_match(name, "lan") || ng_suffix_match(name, "home.arpa") ||
        ng_suffix_match(name, "internal")) return false;
    uint16_t count = rd16(d + 6);
    for (uint16_t i = 0; i < count; i++) {
        o = skip_name(d, len, o);
        if (!o || o + 10 > len) return false;
        uint16_t type = rd16(d + o), rdl = rd16(d + o + 8);
        o += 10;
        if (o + rdl > len) return false;
        if (type == QT_A && rdl == 4 && private_ip(rdip(d + o))) return true;
        o += rdl;
    }
    return false;
}

/* ---- packet filters ---- */

static bool doh_address(uint32_t ip) {
    static const uint8_t a[][4] = {
        {1,1,1,1}, {1,0,0,1}, {8,8,8,8}, {8,8,4,4}, {9,9,9,9}, {149,112,112,112},
        {208,67,222,222}, {208,67,220,220}, {94,140,14,14}, {94,140,15,15},
    };
    for (size_t i = 0; i < sizeof(a) / sizeof(a[0]); i++)
        if (memcmp(&ip, a[i], 4) == 0) return true;
    return false;
}

static bool protocol_blocked(const ng_t *g, uint8_t proto, uint16_t dport, uint32_t dst,
                             const uint8_t *l4, size_t l4len) {
    bool tcp = proto == P_TCP, udp = proto == P_UDP;
    if (NG_FLAG(g, NG_F_DOT) && dport == 853 && (tcp || udp)) return true;
    if (NG_FLAG(g, NG_F_DOH) && dport == 443 && (tcp || udp) && doh_address(dst)) return true;
    if (NG_FLAG(g, NG_F_NOQUIC) && udp && dport == 443) return true;
    if (NG_FLAG(g, NG_F_NOSMTP) && tcp && dport == 25) return true;
    if (NG_FLAG(g, NG_F_NOTELNET) && tcp && (dport == 23 || dport == 2323)) return true;
    if (NG_FLAG(g, NG_F_NOSMB) && ((tcp && (dport == 139 || dport == 445 || dport == 135)) ||
                                   (udp && (dport == 137 || dport == 138)))) return true;
    if (NG_FLAG(g, NG_F_NOTORRENT)) {
        if ((tcp || udp) && ((dport >= 6881 && dport <= 6889) || dport == 6969)) return true;
        if (udp && l4len >= 8 + 12 && memcmp(l4 + 8, "d1:ad2:id20:", 12) == 0) return true;
        if (tcp && l4len >= 20) {
            size_t off = (size_t)(l4[12] >> 4) * 4;
            if (off >= 20 && l4len >= off + 20 &&
                memcmp(l4 + off, "\x13" "BitTorrent protocol", 20) == 0) return true;
        }
    }
    if (NG_FLAG(g, NG_F_NOVPN)) {
        if (udp && (dport == 1194 || dport == 51820 || dport == 500 || dport == 4500 || dport == 1701)) return true;
        if (tcp && (dport == 1194 || dport == 1723)) return true;
        if (proto == 47 || proto == 50) return true;          /* GRE, ESP */
    }
    return false;
}

static bool scan_check(ng_t *g, ng_client_t *c, uint16_t dport, uint64_t ms, const uint8_t *mac) {
    if (ms < c->scan_block_until) return true;
    if (ms - c->scan_win_ms >= 10000) { c->scan_win_ms = ms; c->nports = 0; }
    for (int i = 0; i < c->nports; i++) if (c->ports[i] == dport) return false;
    if (c->nports < NG_SCAN_PORTS) { c->ports[c->nports++] = dport; return false; }
    c->scan_block_until = ms + 30000;
    c->nports = 0;
    ng_event(g, ms, "port scan from", mac);
    return true;
}

ng_verdict_t ng_from_client(ng_t *g, const uint8_t *f, size_t len, size_t total,
                            const ng_now_t *now, uint8_t *reply, size_t *reply_len) {
    *reply_len = 0;
    if (len < ETH_HLEN) return NG_PASS;
    uint16_t et = rd16(f + 12);
    const uint8_t *mac = f + 6;

    if (et == ET_IPV6) return NG_FLAG(g, NG_F_NOIPV6) ? drop(g, NG_D_IPV6) : NG_PASS;
    if (et == ET_ARP) {
        /* a client claiming to be the router */
        if (NG_FLAG(g, NG_F_ARPGUARD) && len >= ETH_HLEN + 28 && g->ap_ip &&
            rdip(f + ETH_HLEN + 14) == g->ap_ip) {
            ng_event(g, now->ms, "ARP spoof from", mac);
            return drop(g, NG_D_ARP);
        }
        return NG_PASS;
    }
    if (et != ET_IPV4 || len < ETH_HLEN + 20) return NG_PASS;

    const uint8_t *ip = f + ETH_HLEN;
    size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
    if ((ip[0] >> 4) != 4 || ihl < 20 || len < ETH_HLEN + ihl) return NG_PASS;
    size_t iplen = rd16(ip + 2);
    if (iplen < ihl) return NG_PASS;
    uint8_t proto = ip[9];
    uint32_t src = rdip(ip + 12), dst = rdip(ip + 16);
    bool first = (rd16(ip + 6) & 0x1FFF) == 0;    /* has the L4 header */

    const uint8_t *l4 = ip + ihl;
    size_t l4len = len - ETH_HLEN - ihl;
    if (l4len > iplen - ihl) l4len = iplen - ihl;    /* ignore Ethernet padding */
    uint16_t sport = 0, dport = 0;
    bool have_ports = first && (proto == P_TCP || proto == P_UDP) && l4len >= 4;
    if (have_ports) { sport = rd16(l4); dport = rd16(l4 + 2); }

    if (NG_FLAG(g, NG_F_ROGUEDHCP) && have_ports && proto == P_UDP && sport == 67) {
        ng_event(g, now->ms, "rogue DHCP from", mac);
        return drop(g, NG_D_DHCP);
    }
    if (proto == P_UDP && dport == 67) return NG_PASS;    /* DHCP always works */

    if (NG_FLAG(g, NG_F_ANTISPOOF) && g->ap_mask && src != 0 && !in_ap_net(g, src))
        return drop(g, NG_D_SPOOF);

    if (dst == g->ap_ip && g->ap_ip) {                     /* to the router itself */
        if (NG_FLAG(g, NG_F_ADMINLOCK) && have_ports && proto == P_TCP &&
            (dport == 22 || dport == g->web_port)) {
            bool any_admin = false;
            for (int i = 0; i < NG_MAX_POLICIES; i++)
                if (g->cfg.policy[i].used && (g->cfg.policy[i].flags & NG_P_ADMIN)) any_admin = true;
            const ng_policy_t *p = ng_policy_find(g, mac);
            if (any_admin && !(p && (p->flags & NG_P_ADMIN))) return drop(g, NG_D_ADMIN);
        }
        return NG_PASS;
    }

    bool dns = have_ports && proto == P_UDP && dport == 53;
    bool local = in_ap_net(g, dst) || multicast_or_bcast(dst);

    if (NG_FLAG(g, NG_F_NOSSDP) && have_ports && proto == P_UDP && dport == 1900)
        return drop(g, NG_D_PROTOCOL);
    if (local) return NG_PASS;

    /* ---- from here on: traffic leaving for another network ---- */
    if (NG_FLAG(g, NG_F_TCPFLAGS) && first && proto == P_TCP && l4len >= 14) {
        uint8_t fl = l4[13] & 0x3F;
        if (fl == 0 || (fl & 0x03) == 0x03 || (fl & 0x06) == 0x06 || fl == 0x29)
            return drop(g, NG_D_FLAGS);
    }
    const ng_policy_t *p = ng_policy_find(g, mac);
    if (private_ip(dst) && (NG_FLAG(g, NG_F_ISOLATE) || (p && (p->flags & NG_P_ISOLATE))) &&
        !(p && (p->flags & NG_P_ADMIN)) && !dns)
        return drop(g, NG_D_ISOLATE);
    if (NG_FLAG(g, NG_F_NOPING) && proto == P_ICMP && first && l4len >= 1 && l4[0] == 8)
        return drop(g, NG_D_PROTOCOL);
    if (protocol_blocked(g, proto, dport, dst, l4, first ? l4len : 0))
        return drop(g, NG_D_PROTOCOL);

    if (g->cfg.dns_lock && have_ports && proto == P_TCP && dport == 53 && dst != g->cfg.dns_lock)
        return drop(g, NG_D_DNSLOCK);

    if (have_ports && proto == P_TCP && l4len >= 14 && (l4[13] & 0x12) == 0x02) {  /* SYN */
        ng_client_t *c = ng_client_get(g, mac, now->ms);
        if (NG_FLAG(g, NG_F_PORTSCAN) && scan_check(g, c, dport, now->ms, mac))
            return drop(g, NG_D_SCAN);
        if (g->cfg.conn_rate) {
            if (now->ms - c->conn_win_ms >= 1000) { c->conn_win_ms = now->ms; c->conn_win = 0; }
            if (c->conn_win >= g->cfg.conn_rate) return drop(g, NG_D_CONNRATE);
            c->conn_win++;
        }
    }

    int r = meter(g, mac, total, now);
    if (r >= 0) return drop(g, r);

    if (dns && l4len >= 8 && !(rd16(ip + 6) & 0x2000))
        return dns_query(g, f, ip, l4, l4len, now, reply, reply_len);
    return NG_PASS;
}

ng_verdict_t ng_to_client(ng_t *g, const uint8_t *f, size_t len, size_t total,
                          const ng_now_t *now) {
    if (len < ETH_HLEN) return NG_PASS;
    uint16_t et = rd16(f + 12);
    if (et == ET_IPV6) return NG_FLAG(g, NG_F_NOIPV6) ? drop(g, NG_D_IPV6) : NG_PASS;
    if (et != ET_IPV4 || len < ETH_HLEN + 20 || (f[0] & 1)) return NG_PASS;
    const uint8_t *ip = f + ETH_HLEN;
    size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
    if ((ip[0] >> 4) != 4 || ihl < 20 || len < ETH_HLEN + ihl) return NG_PASS;
    uint32_t src = rdip(ip + 12);
    if (src == g->ap_ip || in_ap_net(g, src)) return NG_PASS;   /* router/LAN traffic */

    if (NG_FLAG(g, NG_F_REBIND) && ip[9] == P_UDP && (rd16(ip + 6) & 0x3FFF) == 0 &&
        len >= ETH_HLEN + ihl + 8 && rd16(ip + ihl) == 53 &&
        is_rebind(g, ip + ihl + 8, len - ETH_HLEN - ihl - 8)) {
        ng_event(g, now->ms, "DNS rebind blocked for", f);
        return drop(g, NG_D_REBIND);
    }
    int r = meter(g, f, total, now);
    return r >= 0 ? drop(g, r) : NG_PASS;
}
