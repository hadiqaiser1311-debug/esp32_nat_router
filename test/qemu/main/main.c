/* Runs the ESP-IDF side of NetGuard in QEMU: NVS persistence across a reboot,
 * pbuf handling, console registration, heap leaks and task stack use. */
#include <stdio.h>
#include <string.h>
#include "esp_console.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "netguard_esp.h"

extern uint32_t my_ap_ip;
static int fails, checks;
#define CHECK(x) do { checks++; if (!(x)) { fails++; printf("QFAIL line %d: %s\n", __LINE__, #x); } } while (0)

void web_test(int *checks, int *fails);
static uint8_t sent[600];
static size_t sent_len;
static err_t fake_tx(struct netif *n, struct pbuf *p) {
    sent_len = p->tot_len;
    pbuf_copy_partial(p, sent, sizeof(sent), 0);
    return ERR_OK;
}
static void out(void *c, const char *s) { fputs(s, stdout); }
static int run(const char *line) {
    char b[128];
    int ret = -1;
    snprintf(b, sizeof(b), "guard %s", line);
    CHECK(esp_console_run(b, &ret) == ESP_OK);
    return ret;
}

static const uint8_t query[] = {
    2,0,0,0,0,1, 2,0x11,0x22,0x33,0x44,0x55, 8,0,
    0x45,0,0,61, 0,0,0,0, 64,17,0,0, 192,168,4,2, 8,8,8,8,
    0xc3,0x50,0,53, 0,41,0,0,
    0xbe,0xef,1,0, 0,1,0,0,0,0,0,0,
    11,'d','o','u','b','l','e','c','l','i','c','k',3,'n','e','t',0, 0,1,0,1,
};

/* split = 0: one pbuf; otherwise a two part chain */
static bool feed(size_t split) {
    size_t first = split ? split : sizeof(query);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, first, PBUF_RAM);
    memcpy(p->payload, query, first);
    if (split) {
        struct pbuf *q = pbuf_alloc(PBUF_RAW, sizeof(query) - split, PBUF_RAM);
        memcpy(q->payload, query + split, sizeof(query) - split);
        pbuf_cat(p, q);
    }
    sent_len = 0;
    bool consumed = netguard_ap_input(p, NULL, fake_tx);
    pbuf_free(p);
    return consumed;
}

/* measures the stack the packet hook itself needs */
static void hot_task(void *arg) {
    unsigned start = uxTaskGetStackHighWaterMark(NULL);
    for (int i = 0; i < 20; i++) { feed(0); feed(20); }
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 42, PBUF_RAM);
    uint8_t *f = p->payload;
    memset(f, 0, 42);
    f[12] = 8; f[13] = 6;
    memcpy(f + 28, &my_ap_ip, 4);
    CHECK(netguard_ap_input(p, NULL, fake_tx));
    pbuf_free(p);
    printf("heap/stack: hot path used about %u bytes of stack\n",
           start - (unsigned)uxTaskGetStackHighWaterMark(NULL));
    xTaskNotifyGive((TaskHandle_t)arg);
    vTaskDelete(NULL);
}

static void test_task(void *arg) {
    esp_console_config_t cc = ESP_CONSOLE_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_console_init(&cc));
    netguard_init();
    bool second = esp_reset_reason() == ESP_RST_SW;

    if (!second) {
        CHECK(!feed(0));                          /* inactive by default */
        CHECK(run("on ads") == 0);
        CHECK(feed(0));
        CHECK(sent_len > 42 && sent[42] == 0xbe && (sent[44] & 0x80));
        CHECK(feed(20));                          /* chained pbuf */
        CHECK(sent_len > 42);
        /* A leak of even one byte per packet would show as thousands of bytes.
         * A few bytes of one-time allocation elsewhere in the system is not one. */
        for (int i = 0; i < 100; i++) feed(i % 2 ? 0 : 42);    /* warm up */
        size_t h0 = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        for (int i = 0; i < 5000; i++) feed(i % 2 ? 0 : 42);
        size_t h1 = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        for (int i = 0; i < 20000; i++) {
            feed(i % 2 ? 0 : 42);
            if (i % 1000 == 999) vTaskDelay(1);                 /* feed the watchdog */
        }
        size_t h2 = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        printf("heap free: start %u, after 5000 %u, after 25000 %u\n",
               (unsigned)h0, (unsigned)h1, (unsigned)h2);
        CHECK((long)h0 - (long)h2 < 64);
        CHECK(run("block saved.example") == 0);
        CHECK(run("nonsense") != 0);
        CHECK(netguard_import_begin());
        netguard_import_line("0.0.0.0 imported.example");
        CHECK(netguard_import_end() == 1);
        CHECK(netguard_import_begin());           /* nothing usable: keep old */
        netguard_import_line("# nothing");
        CHECK(netguard_import_end() == 0);        /* 0 = previous list kept */
        char j[192];
        netguard_stats_json(j, sizeof(j));
        CHECK(strstr(j, "\"imported\":1") != NULL);
        CHECK(netguard_import_begin());
        netguard_import_line("other.example");
        netguard_import_abort();
        run("status"); run("stats"); run("top"); run("log"); run("clients"); run("lists"); run("help");
        CHECK(run("on arpguard") == 0);          /* logs an event: deepest path */
        xTaskCreate(hot_task, "hot", 4096, xTaskGetCurrentTaskHandle(), 5, NULL);
        CHECK(ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5000)) == 1);
        CHECK(run("off arpguard") == 0);
        printf("stack free: %u bytes\n", (unsigned)uxTaskGetStackHighWaterMark(NULL));
        printf("PHASE1 checks=%d fails=%d\n", checks, fails);
        fflush(stdout);
        esp_restart();
    }

    /* after reboot: everything must come back from NVS */
    CHECK(feed(0));
    char *a1[] = {"check", "saved.example"}, *a2[] = {"check", "imported.example"};
    CHECK(netguard_command(2, a1, out, NULL) == 0);
    CHECK(netguard_command(2, a2, out, NULL) == 0);
    CHECK(netguard_flags() == 1u);
    char json[192];
    netguard_stats_json(json, sizeof(json));
    printf("%s\n", json);
    CHECK(strstr(json, "\"imported\":1") != NULL);
    int wc = 0, wf = 0;
    web_test(&wc, &wf);
    printf("WEB checks=%d fails=%d\n", wc, wf);
    checks += wc;
    fails += wf;
    CHECK(run("off ads") == 0);
    CHECK(run("unblock saved.example") == 0);
    CHECK(run("clearimport") == 0);
    CHECK(!feed(0));
    printf("PHASE2 checks=%d fails=%d\n", checks, fails);
    vTaskDelete(NULL);
}

void app_main(void) {
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    uint8_t ip[4] = {192, 168, 4, 1};
    memcpy(&my_ap_ip, ip, 4);
    /* same size as the smallest task that calls into NetGuard */
    xTaskCreate(test_task, "test", 4096, NULL, 5, NULL);
}
