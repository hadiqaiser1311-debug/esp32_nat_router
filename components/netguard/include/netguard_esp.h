/* ESP-IDF side of NetGuard. SPDX-License-Identifier: MIT */
#pragma once

#include <stdbool.h>
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "netguard.h"

void netguard_init(void);

/* Hot path. Return true if the frame must not be forwarded. */
bool netguard_ap_input(struct pbuf *p, struct netif *netif, netif_linkoutput_fn tx);
bool netguard_ap_output(struct pbuf *p);

/* Run one "guard ..." command (argv without the word guard), persist changes */
int netguard_command(int argc, char **argv, ng_out_t out, void *ctx);

/* Bulk import: begin, feed lines, end (persists). Returns entries kept. */
bool netguard_import_begin(void);
void netguard_import_line(const char *line);
/* end keeps the previous list if nothing usable was fed in */
int netguard_import_end(void);
void netguard_import_abort(void);
uint32_t netguard_flags(void);

/* Fill a small JSON statistics object */
void netguard_stats_json(char *buf, size_t len);
