#pragma once
#include "netguard.h"

#define NG_FLAG(g, f)  (((g)->cfg.flags >> (f)) & 1u)

const char *ng_builtin_match(const ng_t *g, const char *domain);
uint32_t ng_hash(const char *s);
bool ng_suffix_match(const char *domain, const char *entry);
void ng_event(ng_t *g, uint64_t ms, const char *what, const uint8_t *mac);
ng_policy_t *ng_policy_find(ng_t *g, const uint8_t *mac);
ng_client_t *ng_client_get(ng_t *g, const uint8_t *mac, uint64_t ms);
