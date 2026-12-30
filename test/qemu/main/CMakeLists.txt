idf_component_register(SRCS "main.c" "web.c" INCLUDE_DIRS "." "../../../include"
    PRIV_REQUIRES cmd_router netguard console nvs_flash lwip esp_netif esp_timer esp_http_server)
