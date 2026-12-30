/* NetGuard web handlers, included by http_server.c */

#include "pages/page_guard.h"

typedef struct { httpd_req_t *req; esp_err_t err; } guard_sink_t;

/* Send text HTML-escaped without allocating */
static void guard_send_escaped(void *ctx, const char *s)
{
    guard_sink_t *k = ctx;
    char b[256];
    size_t n = 0;
    for (; *s && k->err == ESP_OK; s++) {
        const char *rep = NULL;
        switch (*s) {
            case '<': rep = "&lt;"; break;
            case '>': rep = "&gt;"; break;
            case '&': rep = "&amp;"; break;
            case '"': rep = "&quot;"; break;
            case '\'': rep = "&#39;"; break;
        }
        if (rep) { size_t l = strlen(rep); memcpy(b + n, rep, l); n += l; }
        else b[n++] = *s;
        if (n > sizeof(b) - 8) { k->err = httpd_resp_send_chunk(k->req, b, n); n = 0; }
    }
    if (n && k->err == ESP_OK) k->err = httpd_resp_send_chunk(k->req, b, n);
}

/* Split in place on spaces and run */
static void guard_run(guard_sink_t *k, char *line)
{
    char *argv[8];
    char *save = NULL;
    int argc = 0;
    for (char *t = strtok_r(line, " \t\r\n", &save); t && argc < 8; t = strtok_r(NULL, " \t\r\n", &save)) {
        if (argc == 0 && strcmp(t, "guard") == 0) continue;
        argv[argc++] = t;
    }
    netguard_command(argc, argv, guard_send_escaped, k);
}

static bool guard_allowed(httpd_req_t *req)
{
    return !is_web_password_set() || is_authenticated(req);
}

static esp_err_t guard_page_handler(httpd_req_t *req)
{
    if (!guard_allowed(req)) {
        httpd_resp_set_status(req, "303 See Other");
        httpd_resp_set_hdr(req, "Location", "/?auth_required=1");
        return httpd_resp_send(req, NULL, 0);
    }

    char cmd[200] = "";
    if (req->method == HTTP_POST) {
        if (!check_csrf(req)) {
            return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "CSRF check failed");
        }
        char body[400];
        if (req->content_len >= sizeof(body)) {
            return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Command too long");
        }
        size_t got = 0;
        while (got < req->content_len) {
            int r = httpd_req_recv(req, body + got, req->content_len - got);
            if (r <= 0) return ESP_FAIL;
            got += r;
        }
        body[got] = '\0';
        if (httpd_query_key_value(body, "cmd", cmd, sizeof(cmd)) != ESP_OK) cmd[0] = '\0';
        preprocess_string(cmd);
    }

    SEND_CHUNK(req, GUARD_HEAD, HTTPD_RESP_USE_STRLEN);
    guard_sink_t k = { req, ESP_OK };

    if (cmd[0]) {
        SEND_CHUNK(req, "<h2>Result</h2><pre>", HTTPD_RESP_USE_STRLEN);
        guard_run(&k, cmd);
        SEND_CHUNK(req, "</pre>", HTTPD_RESP_USE_STRLEN);
    }

    SEND_CHUNK(req, "<h2>Switches (green = on)</h2>", HTTPD_RESP_USE_STRLEN);
    uint32_t flags = netguard_flags();
    for (int i = 0; i < NG_F_COUNT; i++) {
        char row[220];
        bool on = (flags >> i) & 1;
        snprintf(row, sizeof(row),
                 "<form method='post' action='/guard'><input type='hidden' name='cmd' value='%s %s'>"
                 "<button class='%s'>%s</button></form>",
                 on ? "off" : "on", ng_flag_name(i), on ? "on" : "", ng_flag_name(i));
        SEND_CHUNK(req, row, HTTPD_RESP_USE_STRLEN);
    }

    static const char *const views[] = { "status", "stats", "clients", "lists", "top", "events", "log" };
    for (size_t i = 0; i < sizeof(views) / sizeof(views[0]); i++) {
        char row[64], line[16];
        snprintf(row, sizeof(row), "<h2>%s</h2><pre>", views[i]);
        SEND_CHUNK(req, row, HTTPD_RESP_USE_STRLEN);
        strlcpy(line, views[i], sizeof(line));
        guard_run(&k, line);
        SEND_CHUNK(req, "</pre>", HTTPD_RESP_USE_STRLEN);
        if (k.err != ESP_OK) return ESP_FAIL;
    }

    SEND_CHUNK(req, GUARD_FORMS, HTTPD_RESP_USE_STRLEN);
    return httpd_resp_send_chunk(req, NULL, 0);
}

static esp_err_t blocklist_upload_handler(httpd_req_t *req)
{
    if (!check_csrf(req)) {
        return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "CSRF check failed");
    }
    if (!guard_allowed(req)) {
        return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "Not authenticated");
    }
    if (req->content_len == 0 || req->content_len > 256 * 1024) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Size must be 1 byte to 256 KB");
    }
    if (!netguard_import_begin()) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    }

    char chunk[512], line[256];
    size_t left = req->content_len, n = 0;
    bool overlong = false;
    int timeouts = 0;
    while (left) {
        int r = httpd_req_recv(req, chunk, left < sizeof(chunk) ? left : sizeof(chunk));
        if (r == HTTPD_SOCK_ERR_TIMEOUT && ++timeouts < 5) continue;
        if (r <= 0) {
            netguard_import_abort();
            return ESP_FAIL;
        }
        left -= r;
        for (int i = 0; i < r; i++) {
            if (chunk[i] == '\n') {
                line[n] = '\0';
                if (!overlong) netguard_import_line(line);
                n = 0;
                overlong = false;
            } else if (n < sizeof(line) - 1) {
                line[n++] = chunk[i];
            } else {
                overlong = true;
            }
        }
    }
    line[n] = '\0';
    if (n && !overlong) netguard_import_line(line);

    int kept = netguard_import_end();
    char msg[96];
    if (kept < 0) snprintf(msg, sizeof(msg), "Could not save (flash full?)");
    else if (kept == 0) snprintf(msg, sizeof(msg), "No usable domains found; previous list kept");
    else snprintf(msg, sizeof(msg), "Imported %d domains (limit %d). Enable 'ads' to use them.", kept, NG_MAX_HASHES);
    return httpd_resp_sendstr(req, msg);
}

static esp_err_t guard_stats_handler(httpd_req_t *req)
{
    if (!guard_allowed(req)) {
        return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "Not authenticated");
    }
    char json[192];
    netguard_stats_json(json, sizeof(json));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, json);
}

static const httpd_uri_t guard_uris[] = {
    { .uri = "/guard", .method = HTTP_GET, .handler = guard_page_handler },
    { .uri = "/guard", .method = HTTP_POST, .handler = guard_page_handler },
    { .uri = "/api/blocklist", .method = HTTP_POST, .handler = blocklist_upload_handler },
    { .uri = "/api/guard-stats", .method = HTTP_GET, .handler = guard_stats_handler },
};
