/* NetGuard: DNS ad blocking, parental controls and client protection.
 * Portable C (no ESP-IDF dependencies) so it can be unit tested on a PC.
 * Callers must serialise access (see netguard_esp.c).
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NG_CFG_MAGIC      0x4E470001u
#define NG_NAME_LEN       48    /* manual list entries, incl. NUL */
#define NG_MAX_BLOCK      24
#define NG_MAX_ALLOW      24
#define NG_MAX_KEYWORDS   8
#define NG_MAX_TLDS       8
#define NG_WORD_LEN       24
#define NG_MAX_LOCAL      12
#define NG_MAX_POLICIES   12    /* MACs with per-client settings */
#define NG_MAX_HASHES     1000  /* imported blocklist entries */
#define NG_MAX_CLIENTS    16    /* runtime state slots */
#define NG_TOP            16
#define NG_LOG            24
#define NG_EVENTS         16
#define NG_SCAN_PORTS     20
#define NG_REPLY_MAX      400

/* Global feature flags (bit numbers) */
enum {
    NG_F_ADBLOCK, NG_F_CAT_TRACKERS, NG_F_CAT_MALWARE, NG_F_CAT_SOCIAL,
    NG_F_CAT_VIDEO, NG_F_CAT_GAMING, NG_F_PUNYCODE, NG_F_NOANY, NG_F_REBIND,
    NG_F_DOT, NG_F_DOH, NG_F_PAUSE_ALL, NG_F_ISOLATE, NG_F_ADMINLOCK,
    NG_F_ANTISPOOF, NG_F_ARPGUARD, NG_F_ROGUEDHCP, NG_F_TCPFLAGS,
    NG_F_PORTSCAN, NG_F_NOIPV6, NG_F_NOQUIC, NG_F_NOSMTP, NG_F_NOTELNET,
    NG_F_NOSMB, NG_F_NOTORRENT, NG_F_NOVPN, NG_F_NOPING, NG_F_NOSSDP,
    NG_F_COUNT
};

/* Per-client policy flags */
#define NG_P_PAUSED   0x01
#define NG_P_BYPASS   0x02  /* not ad blocked */
#define NG_P_ISOLATE  0x04  /* internet only, no private networks */
#define NG_P_ADMIN    0x08  /* may manage router; exempt from global pause/bedtime */

enum { NG_MODE_ZERO = 0, NG_MODE_NXDOMAIN = 1 };

/* Reasons a packet was dropped (statistics) */
enum {
    NG_D_PAUSED, NG_D_SCHEDULE, NG_D_QUOTA, NG_D_SPEED, NG_D_ISOLATE,
    NG_D_ADMIN, NG_D_SPOOF, NG_D_ARP, NG_D_DHCP, NG_D_FLAGS, NG_D_CONNRATE,
    NG_D_SCAN, NG_D_IPV6, NG_D_PROTOCOL, NG_D_DNSLOCK, NG_D_DNSRATE,
    NG_D_REBIND, NG_D_COUNT
};

typedef struct {
    uint16_t start, end;    /* minutes after midnight */
    uint8_t  days;          /* bit0 = Sunday; 0 = schedule off */
} ng_sched_t;

typedef struct {
    uint8_t    used;
    uint8_t    mac[6];
    uint8_t    flags;
    uint32_t   kbps;        /* 0 = unlimited */
    uint32_t   quota_mb;    /* 0 = unlimited, per day */
    ng_sched_t sched;       /* internet blocked inside this window */
} ng_policy_t;

typedef struct {
    char     name[NG_NAME_LEN];
    uint32_t ip;            /* network byte order as stored in memory */
} ng_local_t;

/* Persisted configuration (stored as one blob) */
typedef struct {
    uint32_t    magic;
    uint32_t    flags;
    uint8_t     mode;
    uint16_t    dns_rate;   /* queries/s per client, 0 = off */
    uint16_t    conn_rate;  /* new TCP connections/s per client, 0 = off */
    uint32_t    kbps_all;   /* shared speed limit, 0 = off */
    uint32_t    dns_lock;   /* only allowed DNS server, 0 = off */
    ng_sched_t  bedtime;
    char        block[NG_MAX_BLOCK][NG_NAME_LEN];
    char        allow[NG_MAX_ALLOW][NG_NAME_LEN];
    char        keyword[NG_MAX_KEYWORDS][NG_WORD_LEN];
    char        tld[NG_MAX_TLDS][NG_WORD_LEN];
    ng_local_t  local[NG_MAX_LOCAL];
    ng_policy_t policy[NG_MAX_POLICIES];
} ng_config_t;

typedef struct {
    uint8_t  used;
    uint8_t  mac[6];
    uint64_t last_ms;
    uint32_t dns_total, dns_blocked;
    uint64_t day_bytes;
    uint32_t day;
    int32_t  tokens;        uint64_t token_ms;
    uint16_t dns_win, conn_win;
    uint64_t dns_win_ms, conn_win_ms, scan_win_ms, scan_block_until;
    uint16_t ports[NG_SCAN_PORTS];
    uint8_t  nports;
    uint64_t pause_until;   /* ms; 0 = no timed pause */
} ng_client_t;

typedef struct { char name[NG_NAME_LEN]; uint32_t count; } ng_top_t;
typedef struct { uint32_t secs; uint8_t mac3[3]; uint8_t blocked; uint16_t qtype; char name[NG_NAME_LEN]; } ng_log_t;
typedef struct { uint32_t secs; char text[64]; } ng_event_t;

typedef struct {
    ng_config_t cfg;
    uint32_t   *hashes;     /* sorted, malloc'd */
    uint16_t    nhashes;
    bool        dirty;      /* cfg changed: persist */
    bool        list_dirty; /* imported list changed: persist */

    uint32_t    ap_ip, ap_mask;
    uint16_t    web_port;

    ng_client_t clients[NG_MAX_CLIENTS];
    uint64_t    snooze_until;
    uint64_t    pause_all_until;
    int32_t     all_tokens; uint64_t all_token_ms;

    uint32_t    dns_total, dns_blocked, dns_local;
    uint32_t    drops[NG_D_COUNT];
    ng_top_t    top[NG_TOP];
    ng_log_t    log[NG_LOG];       uint32_t log_count;
    ng_event_t  events[NG_EVENTS]; uint32_t event_count;
} ng_t;

typedef struct {
    uint64_t ms;            /* monotonic */
    bool     time_valid;    /* wall clock synchronised */
    uint8_t  wday;          /* 0 = Sunday */
    uint16_t minute;        /* minutes after local midnight */
    uint32_t day;           /* changes once per day */
} ng_now_t;

typedef enum { NG_PASS = 0, NG_DROP, NG_REPLY } ng_verdict_t;

typedef void (*ng_out_t)(void *ctx, const char *text);

void ng_init(ng_t *g);
void ng_free(ng_t *g);
bool ng_load_config(ng_t *g, const void *blob, size_t len);
bool ng_load_hashes(ng_t *g, const void *blob, size_t len);
bool ng_is_active(const ng_t *g);

/* Frame received from an AP client. len = contiguous bytes at f, total = whole
 * frame length. On NG_REPLY, reply[0..*reply_len) must be sent to the client
 * (reply needs NG_REPLY_MAX bytes) and the original dropped. */
ng_verdict_t ng_from_client(ng_t *g, const uint8_t *f, size_t len, size_t total,
                            const ng_now_t *now, uint8_t *reply, size_t *reply_len);
/* Frame about to be sent to an AP client */
ng_verdict_t ng_to_client(ng_t *g, const uint8_t *f, size_t len, size_t total,
                          const ng_now_t *now);

/* Returns NULL if the name is not blocked, else a short reason */
const char *ng_block_reason(const ng_t *g, const char *domain, uint64_t ms);
bool ng_valid_domain(const char *in, char *out, size_t outlen);

/* Bulk import. Accepts hosts-file, plain-domain and "||domain^" lines. */
void ng_import_begin(ng_t *g);
bool ng_import_line(ng_t *g, const char *line);
void ng_import_end(ng_t *g);

/* Text command interface shared by console and web. Returns 0 on success. */
int ng_command(ng_t *g, int argc, char **argv, const ng_now_t *now, ng_out_t out, void *ctx);

bool ng_parse_mac(const char *s, uint8_t mac[6]);
bool ng_parse_ip(const char *s, uint32_t *ip);
const char *ng_flag_name(int flag);
const char *ng_drop_name(int reason);
