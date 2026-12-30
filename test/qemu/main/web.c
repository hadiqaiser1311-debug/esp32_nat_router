/* Serves the real NetGuard web handlers on the loopback interface and drives
 * them over HTTP. Login and CSRF are stubbed here (they live in http_server.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_http_server.h"
#include "esp_heap_caps.h"
#include "lwip/sockets.h"
#include "netguard_esp.h"

#define SEND_CHUNK(req, ...) \
    do { if (httpd_resp_send_chunk((req), __VA_ARGS__) != ESP_OK) return ESP_FAIL; } while (0)

static bool s_password, s_authed, s_csrf_ok = true;
static bool is_web_password_set(void) { return s_password; }
static bool is_authenticated(httpd_req_t *r) { (void)r; return s_authed; }
static bool check_csrf(httpd_req_t *r) { (void)r; return s_csrf_ok; }
static void preprocess_string(char *s) {
    char *q = s;
    for (char *p = s; *p; p++) {
        if (*p == '%' && p[1] && p[2]) {
            char h[3] = {p[1], p[2], 0};
            *q++ = (char)strtol(h, NULL, 16);
            p += 2;
        } else *q++ = *p == '+' ? ' ' : *p;
    }
    *q = 0;
}

#include "../../../components/http_server/guard_web.inc"

static char resp[24000];
static int http(const char *method, const char *uri, const char *body) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(80),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (connect(s, (struct sockaddr *)&a, sizeof(a))) { close(s); return -1; }
    char head[200];
    int n = snprintf(head, sizeof(head), "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %u\r\n\r\n",
                     method, uri, (unsigned)strlen(body));
    send(s, head, n, 0);
    send(s, body, strlen(body), 0);
    struct timeval tv = { .tv_sec = 4 };   /* slow emulators: flash writes take a while */
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t got = 0;
    int r;
    while (got < sizeof(resp) - 1 && (r = recv(s, resp + got, sizeof(resp) - 1 - got, 0)) > 0) got += r;
    resp[got] = 0;
    close(s);
    return got > 12 ? atoi(resp + 9) : -1;
}

#define CHECK(x) do { checks++; if (!(x)) { fails++; printf("QFAIL web line %d: %s\n", __LINE__, #x); } } while (0)

void web_test(int *out_checks, int *out_fails) {
    int checks = 0, fails = 0;
    httpd_handle_t srv;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 16384;
    ESP_ERROR_CHECK(httpd_start(&srv, &cfg));
    for (size_t i = 0; i < sizeof(guard_uris) / sizeof(guard_uris[0]); i++)
        ESP_ERROR_CHECK(httpd_register_uri_handler(srv, &guard_uris[i]));

    CHECK(http("GET", "/guard", "") == 200);
    CHECK(strstr(resp, "NetGuard") && strstr(resp, "nossdp") && strstr(resp, "</html>"));
    CHECK(http("POST", "/guard", "cmd=on+ads") == 200);
    CHECK(netguard_flags() & 1u);
    CHECK(http("POST", "/guard", "cmd=guard+check+doubleclick.net") == 200);
    CHECK(strstr(resp, "BLOCKED (ads)"));
    /* reflected input must not become markup */
    CHECK(http("POST", "/guard", "cmd=check+%3Cscript%3E") == 200);
    CHECK(!strstr(resp, "<script>alert"));
    CHECK(strstr(resp, "Error: invalid domain"));
    TickType_t t0 = xTaskGetTickCount();
    int up = http("POST", "/api/blocklist", "0.0.0.0 web.example\r\nbad line here\r\nlast.example");
    printf("WEB upload took %u ms\n", (unsigned)pdTICKS_TO_MS(xTaskGetTickCount() - t0));
    if (up != 200 || !strstr(resp, "Imported 2")) printf("WEB upload status=%d reply=[%s]\n", up, resp);
    CHECK(up == 200);
    CHECK(strstr(resp, "Imported 2 domains"));
    CHECK(http("POST", "/api/blocklist", "# only a comment\n") == 200);
    CHECK(strstr(resp, "previous list kept"));
    CHECK(http("GET", "/api/guard-stats", "") == 200);
    CHECK(strstr(resp, "\"imported\":2"));

    s_password = true;
    CHECK(http("GET", "/guard", "") == 303);
    CHECK(http("POST", "/guard", "cmd=off+ads") == 303);
    CHECK(netguard_flags() & 1u);
    CHECK(http("POST", "/api/blocklist", "x.example") == 403);
    CHECK(http("GET", "/api/guard-stats", "") == 403);
    s_authed = true;
    CHECK(http("GET", "/guard", "") == 200);
    s_csrf_ok = false;
    CHECK(http("POST", "/guard", "cmd=off+ads") == 403);
    CHECK(http("POST", "/api/blocklist", "x.example") == 403);
    CHECK(netguard_flags() & 1u);
    s_csrf_ok = true;

    for (int i = 0; i < 3; i++) http("GET", "/guard", "");
    vTaskDelay(pdMS_TO_TICKS(1500));
    size_t before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    for (int i = 0; i < 10; i++) CHECK(http("GET", "/guard", "") == 200);
    vTaskDelay(pdMS_TO_TICKS(1500));
    size_t after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    printf("heap web before %u after %u\n", (unsigned)before, (unsigned)after);
    CHECK(before < after + 2048);   /* lingering TCP state, not a per-request leak */
    httpd_stop(srv);
    CHECK(netguard_import_begin());
    netguard_import_line("imported.example");
    netguard_import_end();
    *out_checks = checks;
    *out_fails = fails;
}
