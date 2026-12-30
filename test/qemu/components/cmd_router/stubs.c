/* Minimal stand-ins for the router functions NetGuard links against.
 * cmd_router is not built here, so its NVS helpers are reimplemented. */
#include "nvs.h"
#include "router_config.h"
#include "wifi_config.h"

uint32_t my_ap_ip;

esp_err_t get_config_param_int(char *name, int *param) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(PARAM_NAMESPACE, NVS_READONLY, &h);
    if (e != ESP_OK) return e;
    int32_t v;
    e = nvs_get_i32(h, name, &v);
    if (e == ESP_OK) *param = v;
    nvs_close(h);
    return e;
}

esp_err_t set_config_param_blob(const char *name, const void *data, size_t len) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(PARAM_NAMESPACE, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, name, data, len);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}
