idf_component_register(
    SRCS "netguard.c" "netguard_lists.c" "netguard_cmd.c" "netguard_esp.c"
    INCLUDE_DIRS "include" "${CMAKE_CURRENT_LIST_DIR}/../../include"
    REQUIRES lwip
    PRIV_REQUIRES console nvs_flash esp_timer esp_netif cmd_router
)
target_compile_options(${COMPONENT_LIB} PRIVATE -Os)
