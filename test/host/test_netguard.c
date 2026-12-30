/* Host unit tests for the NetGuard engine. Run: ./run.sh */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netguard_internal.h"

static int tests, failed, cur_fail;
static const char *cur;
#define CHECK(x) do { if (!(x)) { printf("  FAIL %s:%d %s: %s\n", __FILE__, __LINE__, cur, #x); cur_fail = 1; } } while (0)
#define TEST(n) static void n(void)
#define RUN(n) do { cur = #n; cur_fail = 0; setup(); n(); ng_free(&g); tests++; failed += cur_fail; } while (0)

static ng_t g;
static ng_now_t now;
static uint8_t reply[NG_REPLY_MAX];
static size_t rlen;
static char out[16384];

static const uint8_t CLI[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
static const uint8_t CLI2[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
static const uint8_t RTR[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
#define MAC1 "02:11:22:33:44:55"
#define MAC2 "02:aa:bb:cc:dd:ee"

static uint32_t IP(int a, int b, int c, int d) { uint8_t x[4] = {a,b,c,d}; uint32_t v; memcpy(&v,x,4); return v; }
static void setup(void) {
    ng_init(&g);
    g.ap_ip = IP(192,168,4,1);
    g.ap_mask = IP(255,255,255,0);
    memset(&now, 0, sizeof(now));
    now.ms = 100000; now.time_valid = true; now.wday = 1; now.minute = 12*60; now.day = 1;
}
static void collect(void *c, const char *s) { (void)c; strncat(out, s, sizeof(out) - strlen(out) - 1); }
static int cmd(const char *line) {
    char b[200], *argv[10]; int n = 0;
    snprintf(b, sizeof(b), "%s", line);
    for (char *t = strtok(b, " "); t && n < 10; t = strtok(NULL, " ")) argv[n++] = t;
    out[0] = 0;
    return ng_command(&g, n, argv, &now, collect, NULL);
}

/* ---- frame builders ---- */
static void w16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }
static size_t ipv4(uint8_t *f, const uint8_t *smac, const uint8_t *dmac, int proto,
                   uint32_t src, uint32_t dst, size_t l4len) {
    memset(f, 0, 34);
    memcpy(f, dmac, 6); memcpy(f + 6, smac, 6); w16(f + 12, 0x0800);
    f[14] = 0x45; w16(f + 16, 20 + l4len); f[22] = 64; f[23] = proto;
    memcpy(f + 26, &src, 4); memcpy(f + 30, &dst, 4);
    return 34 + l4len;
}
static size_t tcp(uint8_t *f, uint32_t dst, int dport, int flags) {
    size_t n = ipv4(f, CLI, RTR, 6, IP(192,168,4,2), dst, 20);
    memset(f + 34, 0, 20); w16(f + 34, 40000); w16(f + 36, dport); f[46] = 0x50; f[47] = flags;
    return n;
}
static size_t udp(uint8_t *f, uint32_t src, uint32_t dst, int sport, int dport, const void *pl, size_t plen) {
    size_t n = ipv4(f, CLI, RTR, 17, src, dst, 8 + plen);
    w16(f + 34, sport); w16(f + 36, dport); w16(f + 38, 8 + plen); w16(f + 40, 0);
    if (plen) memcpy(f + 42, pl, plen);
    return n;
}
static size_t dnsq(uint8_t *d, const char *name, int qtype) {
    memset(d, 0, 12); d[0] = 0xBE; d[1] = 0xEF; d[2] = 1; d[5] = 1;
    size_t o = 12;
    while (*name) {
        size_t l = strcspn(name, ".");
        d[o++] = l; memcpy(d + o, name, l); o += l; name += l;
        if (*name) name++;
    }
    d[o++] = 0; w16(d + o, qtype); w16(d + o + 2, 1);
    return o + 4;
}
static ng_verdict_t send_frame(const uint8_t *f, size_t n) {
    return ng_from_client(&g, f, n, n, &now, reply, &rlen);
}
static ng_verdict_t query_to(uint32_t server, const char *name, int qtype) {
    uint8_t f[600], d[300];
    size_t dl = dnsq(d, name, qtype);
    return send_frame(f, udp(f, IP(192,168,4,2), server, 50000, 53, d, dl));
}
static ng_verdict_t query(const char *name, int qtype) { return query_to(IP(8,8,8,8), name, qtype); }
static ng_verdict_t q(const char *name) { return query(name, 1); }
static ng_verdict_t out_tcp(uint32_t dst, int port, int flags) {
    uint8_t f[100]; return send_frame(f, tcp(f, dst, port, flags));
}
static ng_verdict_t out_udp(uint32_t dst, int port) {
    uint8_t f[100]; return send_frame(f, udp(f, IP(192,168,4,2), dst, 40000, port, "x", 1));
}
static ng_verdict_t syn(int port) { return out_tcp(IP(93,184,216,34), port, 0x02); }
static ng_verdict_t web(void) { return out_tcp(IP(93,184,216,34), 443, 0x10); }
static ng_verdict_t down(const uint8_t *mac, uint32_t src, size_t total) {
    static uint8_t f[1600]; ipv4(f, RTR, mac, 6, src, IP(192,168,4,2), 20);
    return ng_to_client(&g, f, 54, total, &now);
}
static uint16_t csum(const uint8_t *p, size_t n, uint32_t s) {
    for (size_t i = 0; i + 1 < n; i += 2) s += p[i] << 8 | p[i + 1];
    if (n & 1) s += p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return s;
}
static int ancount(void) { return reply[42 + 7]; }
static int rcode(void) { return reply[42 + 3] & 0x0f; }

/* ---- ad blocking ---- */
TEST(off_by_default) { CHECK(q("doubleclick.net") == NG_PASS); CHECK(!ng_is_active(&g)); }
TEST(ads_exact_blocked) { cmd("on ads"); CHECK(q("doubleclick.net") == NG_REPLY); CHECK(ng_is_active(&g)); }
TEST(ads_subdomain_blocked) { cmd("on ads"); CHECK(q("a.b.ad.doubleclick.net") == NG_REPLY); }
TEST(ads_case_insensitive) { cmd("on ads"); CHECK(q("AdS.DoubleClick.NET") == NG_REPLY); }
TEST(ads_lookalike_passes) { cmd("on ads"); CHECK(q("notdoubleclick.net") == NG_PASS); CHECK(q("doubleclick.net.example.com") == NG_PASS); }
TEST(normal_site_passes) { cmd("on ads"); CHECK(q("example.com") == NG_PASS); CHECK(q("google.com") == NG_PASS); CHECK(q("github.com") == NG_PASS); }
TEST(cat_trackers) { CHECK(q("google-analytics.com") == NG_PASS); cmd("on trackers"); CHECK(q("google-analytics.com") == NG_REPLY); }
TEST(cat_malware) { cmd("on malware"); CHECK(q("coinhive.com") == NG_REPLY); CHECK(q("doubleclick.net") == NG_PASS); }
TEST(cat_social) { cmd("on social"); CHECK(q("www.instagram.com") == NG_REPLY); CHECK(q("netflix.com") == NG_PASS); }
TEST(cat_video) { cmd("on video"); CHECK(q("r1.googlevideo.com") == NG_REPLY); }
TEST(cat_gaming) { cmd("on gaming"); CHECK(q("www.roblox.com") == NG_REPLY); }
TEST(category_off_again) { cmd("on social"); cmd("off social"); CHECK(q("reddit.com") == NG_PASS); }
TEST(custom_block) { CHECK(cmd("block Bad.Example.") == 0); CHECK(q("bad.example") == NG_REPLY); CHECK(q("x.bad.example") == NG_REPLY); }
TEST(custom_unblock) { cmd("block bad.example"); CHECK(cmd("unblock bad.example") == 0); CHECK(q("bad.example") == NG_PASS); CHECK(cmd("unblock bad.example") == 1); }
TEST(block_no_duplicates) { cmd("block a.com"); cmd("block a.com"); cmd("unblock a.com"); CHECK(q("a.com") == NG_PASS); }
TEST(block_list_full) { char l[40]; for (int i = 0; i < NG_MAX_BLOCK; i++) { snprintf(l, sizeof(l), "block d%d.com", i); CHECK(cmd(l) == 0); } CHECK(cmd("block extra.com") == 1); }
TEST(block_rejects_invalid) { CHECK(cmd("block a..b") == 1); CHECK(cmd("block <x>") == 1); CHECK(cmd("block .") == 1); CHECK(cmd("block aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com") == 1); }
TEST(allow_overrides) { cmd("on ads"); cmd("allow ad.doubleclick.net"); CHECK(q("ad.doubleclick.net") == NG_PASS); CHECK(q("x.doubleclick.net") == NG_REPLY); }
TEST(unallow) { cmd("on ads"); cmd("allow doubleclick.net"); cmd("unallow doubleclick.net"); CHECK(q("doubleclick.net") == NG_REPLY); }
TEST(keyword) { CHECK(cmd("keyword add casino") == 0); CHECK(q("best-casino-online.com") == NG_REPLY); CHECK(q("example.com") == NG_PASS); cmd("keyword del casino"); CHECK(q("best-casino-online.com") == NG_PASS); }
TEST(keyword_too_short) { CHECK(cmd("keyword add ad") == 1); }
TEST(tld_block) { CHECK(cmd("tld add .zip") == 0); CHECK(q("file.zip") == NG_REPLY); CHECK(q("zip.com") == NG_PASS); cmd("tld del zip"); CHECK(q("file.zip") == NG_PASS); }
TEST(punycode) { CHECK(q("xn--pple-43d.com") == NG_PASS); cmd("on punycode"); CHECK(q("xn--pple-43d.com") == NG_REPLY); CHECK(q("www.xn--80ak6aa92e.com") == NG_REPLY); CHECK(q("fooxn--x.com") == NG_PASS); }
TEST(any_query) { cmd("on noany"); CHECK(query("example.com", 255) == NG_REPLY); CHECK(ancount() == 0); CHECK(q("example.com") == NG_PASS); }
TEST(reply_a_zero) {
    cmd("on ads"); CHECK(q("doubleclick.net") == NG_REPLY); CHECK(ancount() == 1); CHECK(rcode() == 0);
    CHECK(memcmp(reply + rlen - 4, "\0\0\0\0", 4) == 0);
}
TEST(reply_addresses_swapped) {
    cmd("on ads"); q("doubleclick.net");
    CHECK(memcmp(reply, CLI, 6) == 0); CHECK(memcmp(reply + 6, RTR, 6) == 0);
    uint32_t s = IP(8,8,8,8), d = IP(192,168,4,2);
    CHECK(memcmp(reply + 26, &s, 4) == 0); CHECK(memcmp(reply + 30, &d, 4) == 0);
    CHECK(reply[34] == 0 && reply[35] == 53); CHECK((reply[36] << 8 | reply[37]) == 50000);
}
TEST(reply_ip_checksum) { cmd("on ads"); q("doubleclick.net"); CHECK(csum(reply + 14, 20, 0) == 0xffff); }
TEST(reply_udp_checksum) {
    cmd("on ads"); q("doubleclick.net");
    size_t ul = rlen - 34;
    CHECK(csum(reply + 34, ul, csum(reply + 26, 8, 0) + 17 + ul) == 0xffff);
}
TEST(reply_lengths) { cmd("on ads"); q("doubleclick.net"); CHECK((size_t)(reply[16] << 8 | reply[17]) == rlen - 14); CHECK((size_t)(reply[38] << 8 | reply[39]) == rlen - 34); }
TEST(reply_keeps_id_and_question) {
    cmd("on ads"); q("doubleclick.net"); uint8_t d[100]; size_t dl = dnsq(d, "doubleclick.net", 1);
    CHECK(reply[42] == 0xBE && reply[43] == 0xEF); CHECK(reply[44] & 0x80);
    CHECK(memcmp(reply + 54, d + 12, dl - 12) == 0);
}
TEST(reply_aaaa) { cmd("on ads"); CHECK(query("doubleclick.net", 28) == NG_REPLY); CHECK(ancount() == 1); static const uint8_t z[16]; CHECK(memcmp(reply + rlen - 16, z, 16) == 0); }
TEST(reply_https_nodata) { cmd("on ads"); CHECK(query("doubleclick.net", 65) == NG_REPLY); CHECK(ancount() == 0); CHECK(rcode() == 0); }
TEST(reply_nxdomain_mode) { cmd("on ads"); cmd("mode nxdomain"); CHECK(q("doubleclick.net") == NG_REPLY); CHECK(rcode() == 3); CHECK(ancount() == 0); cmd("mode zero"); q("doubleclick.net"); CHECK(rcode() == 0); }
TEST(reply_max_name) {
    char n[254]; size_t o = 0;
    for (int l = 0; l < 4; l++) { int c = l < 3 ? 63 : 55; memset(n + o, 'a', c); o += c; n[o++] = '.'; }
    strcpy(n + o - 1, ".zip"); cmd("tld add zip");
    ng_verdict_t v = q(n); CHECK(v == NG_REPLY); CHECK(rlen <= NG_REPLY_MAX);
}
TEST(edns_additional_stripped) {
    cmd("on ads"); uint8_t f[300], d[100]; size_t dl = dnsq(d, "doubleclick.net", 1);
    d[11] = 1; memcpy(d + dl, "\0\0\x29\x10\0\0\0\0\0\0\0", 11);
    CHECK(send_frame(f, udp(f, IP(192,168,4,2), IP(8,8,8,8), 50000, 53, d, dl + 11)) == NG_REPLY);
    CHECK(reply[42 + 11] == 0);
}
TEST(snooze) { cmd("on ads"); cmd("snooze 5"); CHECK(q("doubleclick.net") == NG_PASS); now.ms += 301000; CHECK(q("doubleclick.net") == NG_REPLY); }
TEST(snooze_cancel) { cmd("on ads"); cmd("snooze 5"); cmd("snooze 0"); CHECK(q("doubleclick.net") == NG_REPLY); CHECK(cmd("snooze 9999") == 1); }
TEST(bypass_client) { cmd("on ads"); cmd("bypass " MAC1 " on"); CHECK(q("doubleclick.net") == NG_PASS); cmd("bypass " MAC1 " off"); CHECK(q("doubleclick.net") == NG_REPLY); }
TEST(check_command) { cmd("on ads"); cmd("check doubleclick.net"); CHECK(strstr(out, "BLOCKED (ads)")); cmd("check example.com"); CHECK(strstr(out, "allowed")); }

/* ---- import ---- */
TEST(import_formats) {
    ng_import_begin(&g);
    CHECK(ng_import_line(&g, "0.0.0.0 one.example"));
    CHECK(ng_import_line(&g, "127.0.0.1\ttwo.example # c\r"));
    CHECK(ng_import_line(&g, "three.example"));
    CHECK(ng_import_line(&g, "||four.example^"));
    ng_import_end(&g); CHECK(g.nhashes == 4); cmd("on ads");
    CHECK(q("one.example") == NG_REPLY); CHECK(q("two.example") == NG_REPLY);
    CHECK(q("sub.three.example") == NG_REPLY); CHECK(q("four.example") == NG_REPLY);
    CHECK(q("five.example") == NG_PASS);
}
TEST(import_skips_junk) {
    ng_import_begin(&g);
    const char *bad[] = {"", "# comment", "! adblock comment", "0.0.0.0 localhost", "127.0.0.1 localhost.localdomain",
        "0.0.0.0 0.0.0.0", "||x.example^$third-party", "example.com##.ad", "@@||ok.example^", "com", "a b c"};
    for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); i++) CHECK(!ng_import_line(&g, bad[i]) || (printf("    accepted: %s\n", bad[i]), 0));
    CHECK(g.nhashes == 0);
}
TEST(import_long_line) { char l[2000]; memset(l, 'a', sizeof(l) - 1); l[sizeof(l) - 1] = 0; ng_import_begin(&g); CHECK(!ng_import_line(&g, l)); }
TEST(import_dedupes) { ng_import_begin(&g); ng_import_line(&g, "a.example"); ng_import_line(&g, "a.example"); ng_import_end(&g); CHECK(g.nhashes == 1); }
TEST(import_cap) {
    ng_import_begin(&g); char l[40];
    for (int i = 0; i < NG_MAX_HASHES + 50; i++) { snprintf(l, sizeof(l), "h%d.example", i); ng_import_line(&g, l); }
    ng_import_end(&g); CHECK(g.nhashes == NG_MAX_HASHES); cmd("on ads"); CHECK(q("h0.example") == NG_REPLY); CHECK(q("h999.example") == NG_REPLY);
}
TEST(import_needs_ads_on) { ng_import_begin(&g); ng_import_line(&g, "a.example"); ng_import_end(&g); CHECK(q("a.example") == NG_PASS); }
TEST(import_clear) { cmd("on ads"); ng_import_begin(&g); ng_import_line(&g, "a.example"); ng_import_end(&g); cmd("clearimport"); CHECK(q("a.example") == NG_PASS); CHECK(g.list_dirty); }
TEST(hashes_reload) {
    ng_import_begin(&g); ng_import_line(&g, "b.example"); ng_import_line(&g, "a.example"); ng_import_end(&g);
    uint32_t copy[2] = { g.hashes[1], g.hashes[0] };          /* unsorted */
    ng_free(&g); CHECK(ng_load_hashes(&g, copy, sizeof(copy))); cmd("on ads");
    CHECK(q("a.example") == NG_REPLY); CHECK(q("b.example") == NG_REPLY);
    CHECK(!ng_load_hashes(&g, copy, 3)); CHECK(!ng_load_hashes(&g, copy, (NG_MAX_HASHES + 1) * 4));
}
TEST(config_roundtrip) {
    cmd("on ads"); cmd("block z.example"); static ng_config_t c; c = g.cfg; setup();
    CHECK(ng_load_config(&g, &c, sizeof(c))); CHECK(q("z.example") == NG_REPLY); CHECK(q("doubleclick.net") == NG_REPLY);
}
TEST(config_rejects_bad) {
    static ng_config_t c; c = g.cfg; CHECK(!ng_load_config(&g, &c, sizeof(c) - 1)); c.magic = 1; CHECK(!ng_load_config(&g, &c, sizeof(c)));
}
TEST(config_unterminated_strings) {
    static ng_config_t c; memset(&c, 'a', sizeof(c)); c.magic = NG_CFG_MAGIC; c.flags = 1; memset(c.policy, 0, sizeof(c.policy));
    c.bedtime.days = 0; c.dns_rate = c.conn_rate = 0; c.kbps_all = 0; c.dns_lock = 0;
    CHECK(ng_load_config(&g, &c, sizeof(c))); CHECK(q("example.com") == NG_PASS); cmd("lists");
}

/* ---- local DNS / rebinding / lock ---- */
TEST(local_record) {
    CHECK(cmd("dns add nas.home 192.168.4.50") == 0); CHECK(q("NAS.home") == NG_REPLY); CHECK(ancount() == 1);
    uint32_t ip = IP(192,168,4,50); CHECK(memcmp(reply + rlen - 4, &ip, 4) == 0);
}
TEST(local_record_aaaa_nodata) { cmd("dns add nas.home 192.168.4.50"); CHECK(query("nas.home", 28) == NG_REPLY); CHECK(ancount() == 0); }
TEST(local_record_exact_only) { cmd("dns add nas.home 192.168.4.50"); CHECK(q("x.nas.home") == NG_PASS); }
TEST(local_record_update_delete) {
    cmd("dns add nas.home 192.168.4.50"); cmd("dns add nas.home 192.168.4.51"); q("nas.home"); CHECK(reply[rlen - 1] == 51);
    CHECK(cmd("dns del nas.home") == 0); CHECK(q("nas.home") == NG_PASS); CHECK(cmd("dns del nas.home") == 1);
}
TEST(local_record_bad_ip) { CHECK(cmd("dns add a.home 300.1.1.1") == 1); CHECK(cmd("dns add a.home 1.2.3") == 1); CHECK(cmd("dns add a.home") == 1); }
static size_t answer(uint8_t *f, const char *name, uint32_t ip, uint32_t server) {
    uint8_t d[300]; size_t o = dnsq(d, name, 1);
    d[2] = 0x81; d[3] = 0x80; d[7] = 1;
    memcpy(d + o, "\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4", 12); memcpy(d + o + 12, &ip, 4);
    size_t n = udp(f, server, IP(192,168,4,2), 53, 50000, d, o + 16);
    memcpy(f, CLI, 6); memcpy(f + 6, RTR, 6); return n;
}
static ng_verdict_t resp(const char *name, uint32_t ip) { uint8_t f[600]; size_t n = answer(f, name, ip, IP(8,8,8,8)); return ng_to_client(&g, f, n, n, &now); }
TEST(rebind_blocked) { cmd("on rebind"); CHECK(resp("evil.example", IP(192,168,1,1)) == NG_DROP); CHECK(resp("evil.example", IP(10,0,0,1)) == NG_DROP); CHECK(resp("evil.example", IP(127,0,0,1)) == NG_DROP); CHECK(resp("evil.example", IP(172,31,0,1)) == NG_DROP); }
TEST(rebind_public_ok) { cmd("on rebind"); CHECK(resp("good.example", IP(93,184,216,34)) == NG_PASS); CHECK(resp("good.example", IP(172,32,0,1)) == NG_PASS); CHECK(resp("good.example", IP(0,0,0,0)) == NG_PASS); }
TEST(rebind_local_names_ok) { cmd("on rebind"); CHECK(resp("nas.local", IP(192,168,1,2)) == NG_PASS); CHECK(resp("pc.lan", IP(192,168,1,2)) == NG_PASS); CHECK(resp("router", IP(192,168,1,1)) == NG_PASS); }
TEST(rebind_allowlist) { cmd("on rebind"); cmd("allow plex.direct"); CHECK(resp("a.plex.direct", IP(192,168,1,2)) == NG_PASS); }
TEST(rebind_off) { cmd("on ads"); CHECK(resp("evil.example", IP(192,168,1,1)) == NG_PASS); }
TEST(dns_lock) { CHECK(cmd("dnslock 9.9.9.9") == 0); CHECK(query_to(IP(8,8,8,8), "a.com", 1) == NG_DROP); CHECK(query_to(IP(9,9,9,9), "a.com", 1) == NG_PASS); cmd("dnslock off"); CHECK(q("a.com") == NG_PASS); }
TEST(dns_lock_tcp) { cmd("dnslock 9.9.9.9"); CHECK(out_tcp(IP(8,8,8,8), 53, 2) == NG_DROP); CHECK(out_tcp(IP(9,9,9,9), 53, 2) == NG_PASS); CHECK(cmd("dnslock nonsense") == 1); }
TEST(dns_rate) { cmd("rate dns 3"); for (int i = 0; i < 3; i++) CHECK(q("a.com") == NG_PASS); CHECK(q("a.com") == NG_DROP); now.ms += 1000; CHECK(q("a.com") == NG_PASS); }
TEST(dot) { cmd("on dot"); CHECK(out_tcp(IP(1,2,3,4), 853, 2) == NG_DROP); CHECK(out_udp(IP(1,2,3,4), 853) == NG_DROP); CHECK(web() == NG_PASS); }
TEST(doh_ip) { cmd("on doh"); CHECK(out_tcp(IP(1,1,1,1), 443, 2) == NG_DROP); CHECK(out_udp(IP(8,8,8,8), 443) == NG_DROP); CHECK(web() == NG_PASS); CHECK(q("example.com") == NG_PASS); }
TEST(doh_names_and_canary) { cmd("on doh"); CHECK(q("dns.google") == NG_REPLY); CHECK(q("use-application-dns.net") == NG_REPLY); CHECK(rcode() == 3); }

/* ---- malformed DNS ---- */
static ng_verdict_t rawdns(const uint8_t *d, size_t n) { uint8_t f[700]; return send_frame(f, udp(f, IP(192,168,4,2), IP(8,8,8,8), 50000, 53, d, n)); }
TEST(dns_truncated) { cmd("on ads"); uint8_t d[100]; size_t n = dnsq(d, "doubleclick.net", 1); for (size_t i = 0; i < n; i++) CHECK(rawdns(d, i) == NG_PASS); }
TEST(dns_label_overrun) { cmd("on ads"); uint8_t d[40] = {0,1,1,0,0,1}; d[12] = 60; CHECK(rawdns(d, 20) == NG_PASS); }
TEST(dns_pointer_in_question) { cmd("on ads"); uint8_t d[20] = {0,1,1,0,0,1,0,0,0,0,0,0,0xC0,0x0C,0,1,0,1}; CHECK(rawdns(d, 18) == NG_PASS); }
TEST(dns_multi_question) { cmd("on ads"); uint8_t d[100]; size_t n = dnsq(d, "doubleclick.net", 1); d[5] = 2; CHECK(rawdns(d, n) == NG_PASS); }
TEST(dns_response_from_client) { cmd("on ads"); uint8_t d[100]; size_t n = dnsq(d, "doubleclick.net", 1); d[2] = 0x81; CHECK(rawdns(d, n) == NG_PASS); }
TEST(dns_embedded_nul_dot) { cmd("on ads"); uint8_t d[100]; size_t n = dnsq(d, "doubleclickXnet", 1); d[24] = '.'; CHECK(rawdns(d, n) == NG_PASS); d[24] = 0; CHECK(rawdns(d, n) == NG_PASS); }

/* ---- client controls ---- */
TEST(pause_client) { CHECK(cmd("pause " MAC1) == 0); CHECK(web() == NG_DROP); CHECK(q("a.com") == NG_DROP); CHECK(cmd("resume " MAC1) == 0); CHECK(web() == NG_PASS); CHECK(!ng_is_active(&g)); }
TEST(pause_download) { cmd("pause " MAC1); CHECK(down(CLI, IP(1,2,3,4), 100) == NG_DROP); CHECK(down(CLI2, IP(1,2,3,4), 100) == NG_PASS); }
TEST(pause_keeps_router_dhcp) {
    cmd("pause " MAC1); CHECK(out_tcp(IP(192,168,4,1), 80, 2) == NG_PASS); CHECK(out_udp(IP(255,255,255,255), 67) == NG_PASS);
    CHECK(down(CLI, IP(192,168,4,1), 100) == NG_PASS);
}
TEST(pause_timed) { CHECK(cmd("pause " MAC1 " 2") == 0); CHECK(web() == NG_DROP); now.ms += 119000; CHECK(web() == NG_DROP); now.ms += 2000; CHECK(web() == NG_PASS); }
TEST(pause_timed_resume) { cmd("pause " MAC1 " 60"); cmd("resume " MAC1); CHECK(web() == NG_PASS); }
TEST(pause_all) { cmd("pause all"); CHECK(web() == NG_DROP); cmd("resume all"); CHECK(web() == NG_PASS); }
TEST(pause_all_timed) { cmd("pause all 1"); CHECK(ng_is_active(&g)); CHECK(web() == NG_DROP); now.ms += 61000; CHECK(web() == NG_PASS); }
TEST(pause_all_admin_exempt) { cmd("admin " MAC1 " on"); cmd("pause all"); CHECK(web() == NG_PASS); }
TEST(pause_bad_args) { CHECK(cmd("pause zz") == 1); CHECK(cmd("pause " MAC1 " 0") == 1); CHECK(cmd("pause " MAC1 " x") == 1); CHECK(cmd("pause ff:ff:ff:ff:ff:ff") == 1); }
TEST(bedtime_same_day) { cmd("schedule all 11:00 13:00"); CHECK(web() == NG_DROP); now.minute = 13*60; CHECK(web() == NG_PASS); now.minute = 11*60; CHECK(web() == NG_DROP); }
TEST(bedtime_overnight) {
    cmd("schedule all 22:00 06:00 1"); now.minute = 23*60; CHECK(web() == NG_DROP);
    now.wday = 2; now.minute = 5*60; CHECK(web() == NG_DROP);    /* Tuesday morning */
    now.minute = 23*60; CHECK(web() == NG_PASS);
    now.wday = 1; now.minute = 5*60; CHECK(web() == NG_PASS);
}
TEST(bedtime_week_wrap) { cmd("schedule all 22:00 06:00 6"); now.wday = 0; now.minute = 60; CHECK(web() == NG_DROP); }
TEST(bedtime_no_clock) { cmd("schedule all 00:00 23:59"); now.time_valid = false; CHECK(web() == NG_PASS); }
TEST(schedule_client) { cmd("schedule " MAC1 " 11:00 13:00"); CHECK(web() == NG_DROP); CHECK(down(CLI2, IP(1,2,3,4), 10) == NG_PASS); cmd("schedule " MAC1 " off"); CHECK(web() == NG_PASS); }
TEST(schedule_bad) { CHECK(cmd("schedule all 25:00 06:00") == 1); CHECK(cmd("schedule all 10:00 10:00") == 1); CHECK(cmd("schedule all 10:00 11:00 7") == 1); CHECK(cmd("schedule all 1:00 2:00") == 1); CHECK(cmd("schedule all off") == 0); }
TEST(speed_limit) {
    cmd("limit " MAC1 " 80");                          /* 10000 B/s, burst 10000 */
    CHECK(down(CLI, IP(1,2,3,4), 6000) == NG_PASS); CHECK(down(CLI, IP(1,2,3,4), 4000) == NG_PASS);
    CHECK(down(CLI, IP(1,2,3,4), 1500) == NG_DROP); now.ms += 200; CHECK(down(CLI, IP(1,2,3,4), 1500) == NG_PASS);
}
TEST(speed_long_run_rate) {
    cmd("limit " MAC1 " 800");                         /* 100000 B/s */
    size_t sent = 0; for (int i = 0; i < 10000; i++) { now.ms += 1; if (down(CLI, IP(1,2,3,4), 1500) == NG_PASS) sent += 1500; }
    CHECK(sent > 1000000 && sent < 1150000);
}
TEST(speed_slow_rate_accumulates) { cmd("limit " MAC1 " 1"); while (down(CLI, IP(1,2,3,4), 1500) == NG_PASS) {} for (int i = 0; i < 20000; i++) { now.ms++; down(CLI, IP(1,2,3,4), 100000); } CHECK(down(CLI, IP(1,2,3,4), 1500) == NG_PASS); }
TEST(speed_off) { cmd("limit " MAC1 " 80"); cmd("limit " MAC1 " 0"); for (int i = 0; i < 100; i++) CHECK(down(CLI, IP(1,2,3,4), 1500) == NG_PASS); }
TEST(speed_global) { cmd("limit all 80"); CHECK(down(CLI, IP(1,2,3,4), 9000) == NG_PASS); CHECK(down(CLI2, IP(1,2,3,4), 9000) == NG_DROP); cmd("limit all 0"); CHECK(down(CLI2, IP(1,2,3,4), 9000) == NG_PASS); }
TEST(quota) {
    cmd("quota " MAC1 " 1"); for (int i = 0; i < 700; i++) down(CLI, IP(1,2,3,4), 1500);
    CHECK(down(CLI, IP(1,2,3,4), 1500) == NG_DROP); CHECK(web() == NG_DROP); now.day = 2; CHECK(web() == NG_PASS);
}
TEST(quota_local_not_counted) { cmd("quota " MAC1 " 1"); for (int i = 0; i < 1000; i++) down(CLI, IP(192,168,4,1), 1500); CHECK(web() == NG_PASS); }
TEST(limit_bad) { CHECK(cmd("limit " MAC1 " -1") == 1); CHECK(cmd("limit " MAC1 " 999999999999") == 1); CHECK(cmd("quota zz 5") == 1); }
TEST(policy_table_full_and_reuse) {
    char l[60]; for (int i = 0; i < NG_MAX_POLICIES; i++) { snprintf(l, sizeof(l), "pause 02:00:00:00:01:%02x", i); CHECK(cmd(l) == 0); }
    CHECK(cmd("pause " MAC1) == 1); CHECK(cmd("resume 02:00:00:00:01:00") == 0); CHECK(cmd("pause " MAC1) == 0);
}
TEST(timed_pause_survives_eviction) {
    cmd("pause " MAC1 " 10");
    for (int i = 0; i < 40; i++) { uint8_t m[6] = {2,9,9,9,0,(uint8_t)i}; now.ms++; down(m, IP(1,2,3,4), 100); }
    CHECK(web() == NG_DROP);
}

/* ---- security ---- */
TEST(isolate_global) { cmd("on isolate"); CHECK(out_tcp(IP(192,168,1,10), 80, 2) == NG_DROP); CHECK(out_tcp(IP(10,1,1,1), 80, 2) == NG_DROP); CHECK(web() == NG_PASS); CHECK(query_to(IP(192,168,1,1), "a.com", 1) == NG_PASS); }
TEST(isolate_client) { cmd("isolate " MAC1 " on"); CHECK(out_tcp(IP(192,168,1,10), 80, 2) == NG_DROP); cmd("isolate " MAC1 " off"); CHECK(out_tcp(IP(192,168,1,10), 80, 2) == NG_PASS); }
TEST(adminlock) {
    cmd("on adminlock"); CHECK(out_tcp(IP(192,168,4,1), 80, 2) == NG_PASS);   /* no admin yet: no lockout */
    cmd("admin " MAC2 " on"); CHECK(out_tcp(IP(192,168,4,1), 80, 2) == NG_DROP); CHECK(out_tcp(IP(192,168,4,1), 22, 2) == NG_DROP);
    cmd("admin " MAC1 " on"); CHECK(out_tcp(IP(192,168,4,1), 80, 2) == NG_PASS);
}
TEST(adminlock_web_port) { g.web_port = 8080; cmd("on adminlock"); cmd("admin " MAC2 " on"); CHECK(out_tcp(IP(192,168,4,1), 8080, 2) == NG_DROP); }
TEST(antispoof) { uint8_t f[100]; cmd("on antispoof"); CHECK(send_frame(f, udp(f, IP(6,6,6,6), IP(1,2,3,4), 1, 2, "x", 1)) == NG_DROP); CHECK(web() == NG_PASS); CHECK(send_frame(f, udp(f, IP(0,0,0,0), IP(255,255,255,255), 68, 67, "x", 1)) == NG_PASS); }
static size_t arp(uint8_t *f, uint32_t sender) { memset(f, 0, 42); memcpy(f + 6, CLI, 6); w16(f + 12, 0x0806); memcpy(f + 28, &sender, 4); return 42; }
TEST(arpguard) { uint8_t f[60]; cmd("on arpguard"); CHECK(send_frame(f, arp(f, IP(192,168,4,1))) == NG_DROP); CHECK(send_frame(f, arp(f, IP(192,168,4,2))) == NG_PASS); cmd("events"); CHECK(strstr(out, "ARP spoof")); }
TEST(rogue_dhcp) { uint8_t f[100]; cmd("on roguedhcp"); CHECK(send_frame(f, udp(f, IP(192,168,4,2), IP(255,255,255,255), 67, 68, "x", 1)) == NG_DROP); CHECK(out_udp(IP(255,255,255,255), 67) == NG_PASS); }
TEST(tcp_flags) { cmd("on tcpflags"); CHECK(out_tcp(IP(1,2,3,4), 80, 0) == NG_DROP); CHECK(out_tcp(IP(1,2,3,4), 80, 0x03) == NG_DROP); CHECK(out_tcp(IP(1,2,3,4), 80, 0x06) == NG_DROP); CHECK(out_tcp(IP(1,2,3,4), 80, 0x29) == NG_DROP); CHECK(out_tcp(IP(1,2,3,4), 80, 0x18) == NG_PASS); CHECK(syn(80) == NG_PASS); CHECK(out_tcp(IP(1,2,3,4), 80, 0x11) == NG_PASS); }
TEST(conn_rate) { cmd("rate conn 5"); for (int i = 0; i < 5; i++) CHECK(syn(443) == NG_PASS); CHECK(syn(443) == NG_DROP); CHECK(web() == NG_PASS); now.ms += 1000; CHECK(syn(443) == NG_PASS); CHECK(cmd("rate x 5") == 1); }
TEST(portscan) { cmd("on portscan"); for (int i = 0; i < NG_SCAN_PORTS; i++) CHECK(syn(1000 + i) == NG_PASS); CHECK(syn(2000) == NG_DROP); CHECK(syn(443) == NG_DROP); now.ms += 31000; CHECK(syn(443) == NG_PASS); }
TEST(portscan_browsing_ok) { cmd("on portscan"); for (int i = 0; i < 500; i++) CHECK(syn(i & 1 ? 80 : 443) == NG_PASS); }
TEST(noipv6) { uint8_t f[60] = {0}; w16(f + 12, 0x86DD); CHECK(send_frame(f, 60) == NG_PASS); cmd("on noipv6"); CHECK(send_frame(f, 60) == NG_DROP); CHECK(ng_to_client(&g, f, 60, 60, &now) == NG_DROP); }
TEST(noquic) { cmd("on noquic"); CHECK(out_udp(IP(1,2,3,4), 443) == NG_DROP); CHECK(web() == NG_PASS); }
TEST(nosmtp) { cmd("on nosmtp"); CHECK(syn(25) == NG_DROP); CHECK(syn(587) == NG_PASS); }
TEST(notelnet) { cmd("on notelnet"); CHECK(syn(23) == NG_DROP); CHECK(syn(2323) == NG_DROP); }
TEST(nosmb) { cmd("on nosmb"); CHECK(syn(445) == NG_DROP); CHECK(syn(139) == NG_DROP); CHECK(out_udp(IP(1,2,3,4), 137) == NG_DROP); }
TEST(notorrent_ports) { cmd("on notorrent"); CHECK(syn(6881) == NG_DROP); CHECK(out_udp(IP(1,2,3,4), 6969) == NG_DROP); CHECK(syn(443) == NG_PASS); }
TEST(notorrent_dht_and_handshake) {
    uint8_t f[200]; cmd("on notorrent");
    CHECK(send_frame(f, udp(f, IP(192,168,4,2), IP(1,2,3,4), 1, 40000, "d1:ad2:id20:abcdefgh", 20)) == NG_DROP);
    size_t n = ipv4(f, CLI, RTR, 6, IP(192,168,4,2), IP(1,2,3,4), 40); memset(f + 34, 0, 40); w16(f + 36, 51413); f[46] = 0x50; f[47] = 0x18;
    memcpy(f + 54, "\x13" "BitTorrent protocol", 20); CHECK(send_frame(f, n) == NG_DROP);
}
TEST(novpn) { cmd("on novpn"); CHECK(out_udp(IP(1,2,3,4), 51820) == NG_DROP); CHECK(out_udp(IP(1,2,3,4), 1194) == NG_DROP); CHECK(out_udp(IP(1,2,3,4), 4500) == NG_DROP); CHECK(syn(1723) == NG_DROP); uint8_t f[60]; CHECK(send_frame(f, ipv4(f, CLI, RTR, 50, IP(192,168,4,2), IP(1,2,3,4), 8)) == NG_DROP); CHECK(web() == NG_PASS); }
TEST(noping) { uint8_t f[60]; cmd("on noping"); size_t n = ipv4(f, CLI, RTR, 1, IP(192,168,4,2), IP(1,2,3,4), 8); memset(f + 34, 0, 8); f[34] = 8; CHECK(send_frame(f, n) == NG_DROP); n = ipv4(f, CLI, RTR, 1, IP(192,168,4,2), IP(192,168,4,1), 8); f[34] = 8; CHECK(send_frame(f, n) == NG_PASS); }
TEST(nossdp) { cmd("on nossdp"); CHECK(out_udp(IP(239,255,255,250), 1900) == NG_DROP); }
TEST(fragment_has_no_ports) { uint8_t f[100]; cmd("on nosmtp"); size_t n = tcp(f, IP(1,2,3,4), 25, 2); w16(f + 20, 0x0040); CHECK(send_frame(f, n) == NG_PASS); }
TEST(ethernet_padding_ignored) { uint8_t f[100] = {0}; cmd("on notorrent"); udp(f, IP(192,168,4,2), IP(1,2,3,4), 1, 2, "", 0); memcpy(f + 42, "d1:ad2:id20:", 12); CHECK(send_frame(f, 60) == NG_PASS); }

/* ---- visibility & commands ---- */
TEST(stats_counts) { cmd("on ads"); q("doubleclick.net"); q("a.com"); CHECK(g.dns_total == 2 && g.dns_blocked == 1); cmd("stats"); CHECK(strstr(out, "blocked: 1 (50%)")); }
TEST(top_sorted) { cmd("on ads"); q("adnxs.com"); for (int i = 0; i < 3; i++) q("doubleclick.net"); cmd("top"); CHECK(strstr(out, "doubleclick.net") < strstr(out, "adnxs.com")); }
TEST(top_overflow) { cmd("tld add zip"); char n[30]; for (int i = 0; i < 100; i++) { snprintf(n, sizeof(n), "h%d.zip", i); q(n); } for (int i = 0; i < 200; i++) q("hot.zip"); cmd("top"); CHECK(strstr(out, "hot.zip")); }
TEST(log_rolls) { cmd("on ads"); char n[30]; for (int i = 0; i < 60; i++) { snprintf(n, sizeof(n), "n%d.example", i); q(n); } cmd("log"); CHECK(strstr(out, "n59.example")); CHECK(!strstr(out, "n10.example")); }
TEST(client_counters) { cmd("on ads"); q("doubleclick.net"); q("a.com"); cmd("clients"); CHECK(strstr(out, MAC1 " dns=2 blocked=1")); }
TEST(drop_reasons) { cmd("on noquic"); out_udp(IP(1,2,3,4), 443); cmd("stats"); CHECK(strstr(out, "protocol")); }
TEST(reset_stats) { cmd("on ads"); q("doubleclick.net"); cmd("resetstats"); CHECK(g.dns_total == 0 && g.dns_blocked == 0); }
TEST(status_output) { cmd("on ads"); cmd("on noquic"); cmd("status"); CHECK(strstr(out, "ads")); CHECK(strstr(out, "noquic")); }
TEST(help_lists_all) { cmd("help"); for (int i = 0; i < NG_F_COUNT; i++) CHECK(strstr(out, ng_flag_name(i))); CHECK(strstr(out, "wol")); }
TEST(unknown_commands) { CHECK(cmd("frobnicate") == 1); CHECK(cmd("on nothing") == 1); CHECK(cmd("on") == 1); CHECK(cmd("mode x") == 1); CHECK(cmd("keyword zap abc") == 1); CHECK(cmd("bypass " MAC1 " maybe") == 1); }
TEST(every_flag_toggles) { for (int i = 0; i < NG_F_COUNT; i++) { char l[40]; snprintf(l, sizeof(l), "on %s", ng_flag_name(i)); CHECK(cmd(l) == 0); CHECK(g.cfg.flags & (1u << i)); l[0] = 'o'; snprintf(l, sizeof(l), "off %s", ng_flag_name(i)); CHECK(cmd(l) == 0); } CHECK(g.cfg.flags == 0); }
TEST(dirty_tracking) { CHECK(!g.dirty); cmd("status"); CHECK(!g.dirty); cmd("on ads"); CHECK(g.dirty); }
TEST(mac_parsing) { uint8_t m[6]; CHECK(ng_parse_mac("02-AB-cd-00-11-22", m)); CHECK(!ng_parse_mac("02:ab:cd:00:11", m)); CHECK(!ng_parse_mac("02:ab:cd:00:11:2g", m)); CHECK(!ng_parse_mac("01:00:5e:00:00:01", m)); }

/* ---- robustness: exact-size heap buffers so ASan sees any over-read ---- */
static void all_on(void) {
    g.cfg.flags = (1u << NG_F_COUNT) - 1; g.cfg.flags &= ~(1u << NG_F_PAUSE_ALL); g.cfg.dns_rate = 10000; g.cfg.conn_rate = 10000;
    cmd("dns add nas.home 192.168.4.9");
}
static void fuzz_one(const uint8_t *src, size_t n) {
    uint8_t *f = malloc(n ? n : 1); memcpy(f, src, n);
    ng_from_client(&g, f, n, n, &now, reply, &rlen); CHECK(rlen <= NG_REPLY_MAX);
    ng_to_client(&g, f, n, n, &now); free(f);
}
TEST(fuzz_truncations) {
    uint8_t f[600], d[300]; all_on(); size_t n = udp(f, IP(192,168,4,2), IP(8,8,8,8), 5, 53, d, dnsq(d, "doubleclick.net", 1));
    for (size_t i = 0; i <= n; i++) fuzz_one(f, i);
    n = answer(f, "evil.example", IP(10,0,0,1), IP(8,8,8,8)); for (size_t i = 0; i <= n; i++) fuzz_one(f, i);
}
TEST(fuzz_mutated_queries) {
    srand(1); all_on(); uint8_t f[600], d[300];
    for (int it = 0; it < 100000; it++) {
        size_t n = udp(f, IP(192,168,4,2), IP(8,8,8,8), 5, 53, d, dnsq(d, "a.doubleclick.net", 1));
        for (int k = 0; k < 1 + rand() % 6; k++) f[rand() % n] = rand();
        now.ms += 7; fuzz_one(f, rand() % 4 ? n : (size_t)rand() % (n + 1));
    }
}
TEST(fuzz_mutated_answers) {
    srand(2); all_on(); uint8_t f[600];
    for (int it = 0; it < 100000; it++) {
        size_t n = answer(f, "evil.example", IP(10,0,0,1), IP(8,8,8,8));
        for (int k = 0; k < 1 + rand() % 6; k++) f[42 + rand() % (n - 42)] = rand();
        fuzz_one(f, rand() % 4 ? n : (size_t)rand() % (n + 1));
    }
}
TEST(fuzz_random_frames) {
    srand(3); all_on(); uint8_t f[1600];
    for (int it = 0; it < 100000; it++) {
        size_t n = rand() % 200; for (size_t i = 0; i < n; i++) f[i] = rand();
        if (n > 14 && rand() % 3) { f[12] = 8; f[13] = rand() % 2 ? 0 : 6; if (n > 15) f[14] = 0x40 | (rand() % 16); }
        fuzz_one(f, n);
    }
}
TEST(fuzz_import_and_commands) {
    srand(4); static const char al[] = " .|^#:!0123456789abcxyz-_/<>\t";
    ng_import_begin(&g);
    for (int it = 0; it < 30000; it++) {
        char l[120]; int n = rand() % 119; for (int i = 0; i < n; i++) l[i] = al[rand() % (sizeof(al) - 1)]; l[n] = 0;
        ng_import_line(&g, l);
        static const char *v[] = {"block","allow","pause","limit","quota","schedule","dns add","keyword add","tld add","rate dns","check","snooze","dnslock","on","mode"};
        char c[200]; snprintf(c, sizeof(c), "%s %s", v[rand() % 15], l); cmd(c);
    }
    ng_import_end(&g);
}

int main(void) {
#include "tests.inc"
    printf("%d tests, %d failed\n", tests, failed);
    return failed != 0;
}
