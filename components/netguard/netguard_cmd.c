/* Text commands shared by the serial/SSH console and the web page.
 * SPDX-License-Identifier: MIT */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netguard_internal.h"

static const char *const flag_names[NG_F_COUNT] = {
    "ads", "trackers", "malware", "social", "video", "gaming", "punycode",
    "noany", "rebind", "dot", "doh", "pauseall", "isolate", "adminlock",
    "antispoof", "arpguard", "roguedhcp", "tcpflags", "portscan", "noipv6",
    "noquic", "nosmtp", "notelnet", "nosmb", "notorrent", "novpn", "noping",
    "nossdp",
};
static const char *const drop_names[NG_D_COUNT] = {
    "paused", "schedule", "quota", "speed", "isolate", "adminlock", "spoof",
    "arp", "dhcp", "tcpflags", "connrate", "portscan", "ipv6", "protocol",
    "dnslock", "dnsrate", "rebind",
};

const char *ng_flag_name(int f) { return f >= 0 && f < NG_F_COUNT ? flag_names[f] : "?"; }
const char *ng_drop_name(int r) { return r >= 0 && r < NG_D_COUNT ? drop_names[r] : "?"; }

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool ng_parse_mac(const char *s, uint8_t mac[6]) {
    if (strlen(s) != 17) return false;
    for (int i = 0; i < 6; i++) {
        int h = hexval(s[i * 3]), l = hexval(s[i * 3 + 1]);
        if (h < 0 || l < 0) return false;
        if (i < 5 && s[i * 3 + 2] != ':' && s[i * 3 + 2] != '-') return false;
        mac[i] = (uint8_t)(h << 4 | l);
    }
    return !(mac[0] & 1);   /* unicast only */
}

/* Strict decimal in [0, max] */
static bool parse_num(const char *s, uint32_t max, uint32_t *v) {
    uint64_t n = 0;
    if (!*s) return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return false;
        n = n * 10 + (uint64_t)(*s - '0');
        if (n > max) return false;
    }
    *v = (uint32_t)n;
    return true;
}

bool ng_parse_ip(const char *s, uint32_t *ip) {
    uint8_t b[4];
    for (int i = 0; i < 4; i++) {
        unsigned n = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 4) { n = n * 10 + (unsigned)(*s++ - '0'); digits++; }
        if (!digits || digits > 3 || n > 255) return false;
        b[i] = (uint8_t)n;
        if (i < 3 && *s++ != '.') return false;
    }
    if (*s) return false;
    memcpy(ip, b, 4);
    return true;
}

static bool parse_hhmm(const char *s, uint16_t *min) {
    if (strlen(s) != 5 || s[2] != ':') return false;
    char h[3] = {s[0], s[1], 0};
    uint32_t hh, mm;
    if (!parse_num(h, 23, &hh) || !parse_num(s + 3, 59, &mm)) return false;
    *min = (uint16_t)(hh * 60 + mm);
    return true;
}

typedef struct { ng_t *g; ng_out_t out; void *ctx; } env_t;

static void say(env_t *e, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void say(env_t *e, const char *fmt, ...) {
    char b[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    e->out(e->ctx, b);
}
static int fail(env_t *e, const char *msg) { say(e, "Error: %s\n", msg); return 1; }
static int saved(env_t *e) { e->g->dirty = true; say(e, "OK\n"); return 0; }

/* add/remove a string in a fixed table */
static int list_edit(env_t *e, char *tab, int rows, int width, const char *val, bool add) {
    int free_row = -1;
    for (int i = 0; i < rows; i++) {
        char *r = tab + i * width;
        if (r[0] && strcmp(r, val) == 0) {
            if (add) return saved(e);
            r[0] = 0;
            return saved(e);
        }
        if (!r[0] && free_row < 0) free_row = i;
    }
    if (!add) return fail(e, "not found");
    if (free_row < 0) return fail(e, "list full");
    snprintf(tab + free_row * width, (size_t)width, "%s", val);
    return saved(e);
}

static int domain_edit(env_t *e, char tab[][NG_NAME_LEN], int rows, const char *arg, bool add) {
    char d[NG_NAME_LEN];
    if (!ng_valid_domain(arg, d, sizeof(d))) return fail(e, "invalid domain (max 47 characters)");
    return list_edit(e, tab[0], rows, NG_NAME_LEN, d, add);
}

static ng_policy_t *policy_for(env_t *e, const uint8_t *mac) {
    ng_policy_t *p = ng_policy_find(e->g, mac);
    if (p) return p;
    for (int i = 0; i < NG_MAX_POLICIES; i++) {
        p = &e->g->cfg.policy[i];
        if (!p->used) {
            memset(p, 0, sizeof(*p));
            p->used = 1;
            memcpy(p->mac, mac, 6);
            return p;
        }
    }
    return NULL;
}

/* forget entries that no longer do anything */
static void policy_gc(ng_policy_t *p) {
    if (!p->flags && !p->kbps && !p->quota_mb && !p->sched.days) p->used = 0;
}

static int set_policy_flag(env_t *e, const char *mac_s, uint8_t bit, bool on) {
    uint8_t mac[6];
    if (!ng_parse_mac(mac_s, mac)) return fail(e, "invalid MAC");
    ng_policy_t *p = on ? policy_for(e, mac) : ng_policy_find(e->g, mac);
    if (!p) return on ? fail(e, "client table full") : (say(e, "OK\n"), 0);
    if (on) p->flags |= bit; else p->flags &= (uint8_t)~bit;
    policy_gc(p);
    return saved(e);
}

static const char *fmt_ip(uint32_t ip, char *b) {
    const uint8_t *o = (const uint8_t *)&ip;
    snprintf(b, 16, "%u.%u.%u.%u", o[0], o[1], o[2], o[3]);
    return b;
}

static void show_status(env_t *e, const ng_now_t *now) {
    ng_t *g = e->g;
    say(e, "Features on:");
    for (int i = 0; i < NG_F_COUNT; i++) if (NG_FLAG(g, i)) say(e, " %s", flag_names[i]);
    say(e, "\nBlock reply: %s\n", g->cfg.mode == NG_MODE_NXDOMAIN ? "nxdomain" : "zero");
    if (g->snooze_until > now->ms)
        say(e, "Ad blocking snoozed for %u s\n", (unsigned)((g->snooze_until - now->ms) / 1000));
    say(e, "Imported domains: %u\n", g->nhashes);
    say(e, "DNS rate: %u/s  Conn rate: %u/s  Speed limit: %lu kbit/s\n",
        g->cfg.dns_rate, g->cfg.conn_rate, (unsigned long)g->cfg.kbps_all);
    char ip[16];
    if (g->cfg.dns_lock) say(e, "DNS lock: %s\n", fmt_ip(g->cfg.dns_lock, ip));
    if (g->cfg.bedtime.days)
        say(e, "Bedtime: %02u:%02u-%02u:%02u\n", g->cfg.bedtime.start / 60, g->cfg.bedtime.start % 60,
            g->cfg.bedtime.end / 60, g->cfg.bedtime.end % 60);
    if (!now->time_valid) say(e, "Clock not synchronised: schedules are not enforced yet\n");
}

static void show_stats(env_t *e) {
    ng_t *g = e->g;
    say(e, "DNS queries: %lu  blocked: %lu (%lu%%)  local answers: %lu\n",
        (unsigned long)g->dns_total, (unsigned long)g->dns_blocked,
        (unsigned long)(g->dns_total ? (uint64_t)g->dns_blocked * 100 / g->dns_total : 0),
        (unsigned long)g->dns_local);
    say(e, "Dropped packets:\n");
    for (int i = 0; i < NG_D_COUNT; i++)
        if (g->drops[i]) say(e, "  %-10s %lu\n", drop_names[i], (unsigned long)g->drops[i]);
}

static void show_top(env_t *e) {
    bool done[NG_TOP] = {false};
    for (int n = 0; n < NG_TOP; n++) {
        int best = -1;
        for (int i = 0; i < NG_TOP; i++)
            if (!done[i] && e->g->top[i].count && (best < 0 || e->g->top[i].count > e->g->top[best].count))
                best = i;
        if (best < 0) break;
        done[best] = true;
        say(e, "%6lu  %s\n", (unsigned long)e->g->top[best].count, e->g->top[best].name);
    }
}

static void show_log(env_t *e) {
    ng_t *g = e->g;
    uint32_t n = g->log_count < NG_LOG ? g->log_count : NG_LOG;
    for (uint32_t k = g->log_count - n; k < g->log_count; k++) {
        const ng_log_t *l = &g->log[k % NG_LOG];
        say(e, "%7lus ..%02x:%02x:%02x %-5s type %-3u %s\n", (unsigned long)l->secs, l->mac3[0],
            l->mac3[1], l->mac3[2], l->blocked ? "BLOCK" : "ok", l->qtype, l->name);
    }
}

static void show_clients(env_t *e) {
    ng_t *g = e->g;
    say(e, "Rules:\n");
    for (int i = 0; i < NG_MAX_POLICIES; i++) {
        const ng_policy_t *p = &g->cfg.policy[i];
        if (!p->used) continue;
        say(e, "  %02x:%02x:%02x:%02x:%02x:%02x%s%s%s%s", p->mac[0], p->mac[1], p->mac[2], p->mac[3],
            p->mac[4], p->mac[5], p->flags & NG_P_PAUSED ? " paused" : "",
            p->flags & NG_P_BYPASS ? " bypass" : "", p->flags & NG_P_ISOLATE ? " isolate" : "",
            p->flags & NG_P_ADMIN ? " admin" : "");
        if (p->kbps) say(e, " limit=%lukbit", (unsigned long)p->kbps);
        if (p->quota_mb) say(e, " quota=%luMB", (unsigned long)p->quota_mb);
        if (p->sched.days) say(e, " off=%02u:%02u-%02u:%02u", p->sched.start / 60, p->sched.start % 60,
                              p->sched.end / 60, p->sched.end % 60);
        say(e, "\n");
    }
    say(e, "Activity since boot:\n");
    for (int i = 0; i < NG_MAX_CLIENTS; i++) {
        const ng_client_t *c = &g->clients[i];
        if (!c->used) continue;
        say(e, "  %02x:%02x:%02x:%02x:%02x:%02x dns=%lu blocked=%lu today=%luKB\n", c->mac[0], c->mac[1],
            c->mac[2], c->mac[3], c->mac[4], c->mac[5], (unsigned long)c->dns_total,
            (unsigned long)c->dns_blocked, (unsigned long)(c->day_bytes / 1024));
    }
}

/* "HH:MM HH:MM [days]" where days is e.g. 0123456 (0 = Sunday) */
static bool parse_sched(int argc, char **argv, ng_sched_t *s) {
    if (argc == 1 && strcmp(argv[0], "off") == 0) { memset(s, 0, sizeof(*s)); return true; }
    if (argc < 2 || argc > 3) return false;
    ng_sched_t t = {0, 0, 0x7F};
    if (!parse_hhmm(argv[0], &t.start) || !parse_hhmm(argv[1], &t.end) || t.start == t.end) return false;
    if (argc == 3) {
        t.days = 0;
        for (const char *p = argv[2]; *p; p++) {
            if (*p < '0' || *p > '6') return false;
            t.days |= (uint8_t)(1 << (*p - '0'));
        }
        if (!t.days) return false;
    }
    *s = t;
    return true;
}

static void show_help(env_t *e) {
    e->out(e->ctx,
        "guard status|stats|top|log|events|clients|lists|resetstats\n"
        "guard on|off <feature>   features:");
    for (int i = 0; i < NG_F_COUNT; i++) say(e, " %s", flag_names[i]);
    e->out(e->ctx,
        "\nguard mode zero|nxdomain\n"
        "guard snooze <minutes>            (0 = resume now)\n"
        "guard block|unblock|allow|unallow <domain>\n"
        "guard keyword add|del <word>\n");
    e->out(e->ctx,
        "guard tld add|del <tld>\n"
        "guard check <domain>\n"
        "guard clearimport\n"
        "guard dns add <name> <ip> | guard dns del <name>\n");
    e->out(e->ctx,
        "guard pause <mac|all> [minutes]\n"
        "guard resume <mac|all>\n"
        "guard bypass|isolate|admin <mac> on|off\n");
    e->out(e->ctx,
        "guard limit <mac|all> <kbit/s>    (0 = off)\n"
        "guard quota <mac> <MB per day>    (0 = off)\n"
        "guard schedule <mac|all> <HH:MM> <HH:MM> [days 0-6] | off\n");
    e->out(e->ctx,
        "guard dnslock <ip|off>\n"
        "guard rate dns|conn <per second>  (0 = off)\n"
        "guard wol <mac>\n");
}

int ng_command(ng_t *g, int argc, char **argv, const ng_now_t *now, ng_out_t out, void *ctx) {
    env_t env = {g, out, ctx}, *e = &env;
    ng_config_t *c = &g->cfg;
    if (argc < 1) { show_help(e); return 0; }
    const char *v = argv[0];
    const char *a = argc > 1 ? argv[1] : NULL;
    const char *b = argc > 2 ? argv[2] : NULL;
    uint8_t mac[6];
    uint32_t n;

    if (!strcmp(v, "help")) { show_help(e); return 0; }
    if (!strcmp(v, "status")) { show_status(e, now); return 0; }
    if (!strcmp(v, "stats")) { show_stats(e); return 0; }
    if (!strcmp(v, "top")) { show_top(e); return 0; }
    if (!strcmp(v, "log")) { show_log(e); return 0; }
    if (!strcmp(v, "clients")) { show_clients(e); return 0; }
    if (!strcmp(v, "events")) {
        uint32_t cnt = g->event_count < NG_EVENTS ? g->event_count : NG_EVENTS;
        for (uint32_t k = g->event_count - cnt; k < g->event_count; k++)
            say(e, "%7lus %s\n", (unsigned long)g->events[k % NG_EVENTS].secs, g->events[k % NG_EVENTS].text);
        return 0;
    }
    if (!strcmp(v, "lists")) {
        for (int i = 0; i < NG_MAX_BLOCK; i++) if (c->block[i][0]) say(e, "block   %s\n", c->block[i]);
        for (int i = 0; i < NG_MAX_ALLOW; i++) if (c->allow[i][0]) say(e, "allow   %s\n", c->allow[i]);
        for (int i = 0; i < NG_MAX_KEYWORDS; i++) if (c->keyword[i][0]) say(e, "keyword %s\n", c->keyword[i]);
        for (int i = 0; i < NG_MAX_TLDS; i++) if (c->tld[i][0]) say(e, "tld     %s\n", c->tld[i]);
        char ip[16];
        for (int i = 0; i < NG_MAX_LOCAL; i++)
            if (c->local[i].name[0]) say(e, "dns     %s %s\n", c->local[i].name, fmt_ip(c->local[i].ip, ip));
        return 0;
    }
    if (!strcmp(v, "resetstats")) {
        g->dns_total = g->dns_blocked = g->dns_local = 0;
        memset(g->drops, 0, sizeof(g->drops));
        memset(g->top, 0, sizeof(g->top));
        g->log_count = g->event_count = 0;
        for (int i = 0; i < NG_MAX_CLIENTS; i++) g->clients[i].dns_total = g->clients[i].dns_blocked = 0;
        say(e, "OK\n");
        return 0;
    }
    if (!strcmp(v, "clearimport")) { ng_import_begin(g); say(e, "OK\n"); return 0; }

    if ((!strcmp(v, "on") || !strcmp(v, "off")) && argc == 2) {
        for (int i = 0; i < NG_F_COUNT; i++) {
            if (strcmp(a, flag_names[i])) continue;
            if (v[1] == 'n') c->flags |= 1u << i;
            else {
                c->flags &= ~(1u << i);
                if (i == NG_F_PAUSE_ALL) g->pause_all_until = 0;
            }
            return saved(e);
        }
        return fail(e, "unknown feature (see guard help)");
    }
    if (!strcmp(v, "mode") && argc == 2) {
        if (!strcmp(a, "zero")) c->mode = NG_MODE_ZERO;
        else if (!strcmp(a, "nxdomain")) c->mode = NG_MODE_NXDOMAIN;
        else return fail(e, "use zero or nxdomain");
        return saved(e);
    }
    if (!strcmp(v, "snooze") && argc == 2) {
        if (!parse_num(a, 1440, &n)) return fail(e, "minutes must be 0-1440");
        g->snooze_until = n ? now->ms + (uint64_t)n * 60000 : 0;
        say(e, "OK\n");
        return 0;
    }
    if (!strcmp(v, "block") && argc == 2) return domain_edit(e, c->block, NG_MAX_BLOCK, a, true);
    if (!strcmp(v, "unblock") && argc == 2) return domain_edit(e, c->block, NG_MAX_BLOCK, a, false);
    if (!strcmp(v, "allow") && argc == 2) return domain_edit(e, c->allow, NG_MAX_ALLOW, a, true);
    if (!strcmp(v, "unallow") && argc == 2) return domain_edit(e, c->allow, NG_MAX_ALLOW, a, false);
    if ((!strcmp(v, "keyword") || !strcmp(v, "tld")) && argc == 3) {
        bool add = !strcmp(a, "add");
        if (!add && strcmp(a, "del")) return fail(e, "use add or del");
        char w[NG_WORD_LEN];
        const char *src = (v[0] == 't' && b[0] == '.') ? b + 1 : b;
        if (!ng_valid_domain(src, w, sizeof(w))) return fail(e, "invalid value (max 23 characters)");
        if (v[0] == 'k') {
            if (strlen(w) < 3) return fail(e, "keyword needs at least 3 characters");
            return list_edit(e, c->keyword[0], NG_MAX_KEYWORDS, NG_WORD_LEN, w, add);
        }
        return list_edit(e, c->tld[0], NG_MAX_TLDS, NG_WORD_LEN, w, add);
    }
    if (!strcmp(v, "check") && argc == 2) {
        char d[254];
        if (!ng_valid_domain(a, d, sizeof(d))) return fail(e, "invalid domain");
        const char *r = ng_block_reason(g, d, now->ms);
        if (r) say(e, "BLOCKED (%s)\n", r); else say(e, "allowed\n");
        return 0;
    }
    if (!strcmp(v, "dns") && argc >= 3) {
        char d[NG_NAME_LEN];
        if (!ng_valid_domain(b, d, sizeof(d))) return fail(e, "invalid name");
        ng_local_t *slot = NULL, *found = NULL;
        for (int i = 0; i < NG_MAX_LOCAL; i++) {
            if (!strcmp(c->local[i].name, d)) found = &c->local[i];
            else if (!c->local[i].name[0] && !slot) slot = &c->local[i];
        }
        if (!strcmp(a, "del") && argc == 3) {
            if (!found) return fail(e, "not found");
            memset(found, 0, sizeof(*found));
            return saved(e);
        }
        uint32_t ip;
        if (strcmp(a, "add") || argc != 4 || !ng_parse_ip(argv[3], &ip))
            return fail(e, "use: guard dns add <name> <ip>");
        if (!found) found = slot;
        if (!found) return fail(e, "list full");
        snprintf(found->name, sizeof(found->name), "%s", d);
        found->ip = ip;
        return saved(e);
    }
    if (!strcmp(v, "pause") && (argc == 2 || argc == 3)) {
        n = 0;
        if (b && (!parse_num(b, 10080, &n) || !n)) return fail(e, "minutes must be 1-10080");
        if (!strcmp(a, "all")) {
            if (n) g->pause_all_until = now->ms + (uint64_t)n * 60000;
            else c->flags |= 1u << NG_F_PAUSE_ALL;
            return saved(e);
        }
        if (!n) return set_policy_flag(e, a, NG_P_PAUSED, true);
        if (!ng_parse_mac(a, mac)) return fail(e, "invalid MAC");
        ng_client_get(g, mac, now->ms)->pause_until = now->ms + (uint64_t)n * 60000;
        say(e, "OK (timed pauses end on reboot)\n");
        return 0;
    }
    if (!strcmp(v, "resume") && argc == 2) {
        if (!strcmp(a, "all")) {
            c->flags &= ~(1u << NG_F_PAUSE_ALL);
            g->pause_all_until = 0;
            return saved(e);
        }
        if (!ng_parse_mac(a, mac)) return fail(e, "invalid MAC");
        for (int i = 0; i < NG_MAX_CLIENTS; i++)
            if (g->clients[i].used && !memcmp(g->clients[i].mac, mac, 6)) g->clients[i].pause_until = 0;
        return set_policy_flag(e, a, NG_P_PAUSED, false);
    }
    if ((!strcmp(v, "bypass") || !strcmp(v, "isolate") || !strcmp(v, "admin")) && argc == 3) {
        if (strcmp(b, "on") && strcmp(b, "off")) return fail(e, "use on or off");
        uint8_t bit = v[0] == 'b' ? NG_P_BYPASS : v[0] == 'i' ? NG_P_ISOLATE : NG_P_ADMIN;
        return set_policy_flag(e, a, bit, b[1] == 'n');
    }
    if ((!strcmp(v, "limit") || !strcmp(v, "quota")) && argc == 3) {
        bool limit = v[0] == 'l';
        if (!parse_num(b, limit ? 100000 : 1000000, &n)) return fail(e, "invalid number");
        if (limit && !strcmp(a, "all")) { c->kbps_all = n; g->all_token_ms = 0; return saved(e); }
        if (!ng_parse_mac(a, mac)) return fail(e, "invalid MAC");
        ng_policy_t *p = n ? policy_for(e, mac) : ng_policy_find(g, mac);
        if (!p) return n ? fail(e, "client table full") : (say(e, "OK\n"), 0);
        if (limit) {
            p->kbps = n;
            ng_client_get(g, mac, now->ms)->tokens = -1;
        } else p->quota_mb = n;
        policy_gc(p);
        return saved(e);
    }
    if (!strcmp(v, "schedule") && argc >= 3) {
        ng_sched_t s;
        if (!parse_sched(argc - 2, argv + 2, &s)) return fail(e, "use <HH:MM> <HH:MM> [days] or off");
        if (!strcmp(a, "all")) { c->bedtime = s; return saved(e); }
        if (!ng_parse_mac(a, mac)) return fail(e, "invalid MAC");
        ng_policy_t *p = s.days ? policy_for(e, mac) : ng_policy_find(g, mac);
        if (!p) return s.days ? fail(e, "client table full") : (say(e, "OK\n"), 0);
        p->sched = s;
        policy_gc(p);
        return saved(e);
    }
    if (!strcmp(v, "dnslock") && argc == 2) {
        uint32_t ip = 0;
        if (strcmp(a, "off") && (!ng_parse_ip(a, &ip) || !ip)) return fail(e, "use an IP or off");
        c->dns_lock = ip;
        return saved(e);
    }
    if (!strcmp(v, "rate") && argc == 3) {
        if (!parse_num(b, 10000, &n)) return fail(e, "invalid number");
        if (!strcmp(a, "dns")) c->dns_rate = (uint16_t)n;
        else if (!strcmp(a, "conn")) c->conn_rate = (uint16_t)n;
        else return fail(e, "use dns or conn");
        return saved(e);
    }
    return fail(e, "unknown command or wrong arguments (see guard help)");
}
