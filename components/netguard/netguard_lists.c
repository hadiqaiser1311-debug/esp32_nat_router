/* Built-in domain lists. Each entry also covers all of its subdomains.
 * Deliberately small and conservative; use the import function for big lists.
 * SPDX-License-Identifier: MIT
 */
#include <string.h>
#include "netguard_internal.h"

static const char *const ads[] = {
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "googletagservices.com", "adservice.google.com", "admob.com", "adnxs.com",
    "adsrvr.org", "adform.net", "advertising.com", "adcolony.com",
    "applovin.com", "unityads.unity3d.com", "vungle.com", "chartboost.com",
    "inmobi.com", "mopub.com", "smaato.net", "startappservice.com",
    "taboola.com", "outbrain.com", "criteo.com", "criteo.net",
    "pubmatic.com", "rubiconproject.com", "openx.net", "casalemedia.com",
    "indexww.com", "sharethrough.com", "teads.tv", "triplelift.com",
    "yieldmo.com", "3lift.com", "bidswitch.net", "contextweb.com",
    "smartadserver.com", "media.net", "revcontent.com", "mgid.com",
    "popads.net", "popcash.net", "propellerads.com", "adsterra.com",
    "exoclick.com", "zedo.com", "serving-sys.com", "amazon-adsystem.com",
    "ads-twitter.com", "ads.linkedin.com", "ads.yahoo.com",
    "advertising.yahoo.com", "ads.tiktok.com", "ironsrc.com",
    "supersonicads.com", "tapjoy.com", "fyber.com", "liftoff.io",
    "gumgum.com", "sonobi.com", "lijit.com", "spotxchange.com",
    "moatads.com", "adroll.com", "rlcdn.com", "an.yandex.ru",
    "ads.samsung.com", "ad.xiaomi.com", "ads.roku.com",
};
static const char *const trackers[] = {
    "google-analytics.com", "analytics.google.com", "googletagmanager.com",
    "scorecardresearch.com", "quantserve.com", "hotjar.com", "mixpanel.com",
    "segment.io", "segment.com", "amplitude.com", "fullstory.com",
    "mouseflow.com", "crazyegg.com", "newrelic.com", "nr-data.net",
    "appsflyer.com", "adjust.com", "branch.io", "kochava.com",
    "app-measurement.com", "crashlytics.com", "flurry.com",
    "connect.facebook.net", "pixel.facebook.com", "bat.bing.com",
    "clarity.ms", "demdex.net", "omtrdc.net", "everesttech.net",
    "bluekai.com", "krxd.net", "exelator.com", "agkn.com",
    "chartbeat.com", "parsely.com", "statcounter.com",
    "vortex.data.microsoft.com", "telemetry.microsoft.com",
    "metrics.icloud.com", "analytics.tiktok.com", "data.mistat.xiaomi.com",
    "samsungacr.com", "logs.roku.com",
};
static const char *const malware[] = {
    "coinhive.com", "coin-hive.com", "crypto-loot.com", "cryptoloot.pro",
    "coinimp.com", "minero.cc", "webminepool.com", "jsecoin.com",
    "authedmine.com", "ppoi.org", "monerominer.rocks", "supportxmr.com",
    "nanopool.org", "minexmr.com", "2giga.link", "cnhv.co",
};
static const char *const social[] = {
    "facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com",
    "tiktok.com", "tiktokcdn.com", "tiktokv.com", "snapchat.com",
    "sc-cdn.net", "twitter.com", "x.com", "twimg.com", "reddit.com",
    "redd.it", "redditmedia.com", "pinterest.com", "pinimg.com",
    "tumblr.com", "threads.net", "discord.com", "discord.gg",
    "discordapp.com",
};
static const char *const video[] = {
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "netflix.com", "nflxvideo.net", "nflximg.net", "twitch.tv",
    "ttvnw.net", "disneyplus.com", "disney-plus.net", "primevideo.com",
    "hulu.com", "vimeo.com", "dailymotion.com",
};
static const char *const gaming[] = {
    "roblox.com", "rbxcdn.com", "minecraft.net", "steampowered.com",
    "steamcontent.com", "steamcommunity.com", "epicgames.com",
    "fortnite.com", "playstation.net", "xboxlive.com", "ea.com",
    "riotgames.com", "battle.net",
};
/* DoH endpoints; use-application-dns.net is Firefox's "don't use DoH" canary */
static const char *const doh[] = {
    "use-application-dns.net", "dns.google", "cloudflare-dns.com",
    "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
    "dns.adguard.com", "dns.adguard-dns.com", "dns.nextdns.io",
    "doh.cleanbrowsing.org", "mask.icloud.com", "mask-h2.icloud.com",
};

#define LIST(a, flag, label) { a, sizeof(a) / sizeof(a[0]), flag, label }
static const struct {
    const char *const *names; size_t n; int flag; const char *label;
} lists[] = {
    LIST(ads, NG_F_ADBLOCK, "ads"),
    LIST(trackers, NG_F_CAT_TRACKERS, "tracker"),
    LIST(malware, NG_F_CAT_MALWARE, "malware"),
    LIST(social, NG_F_CAT_SOCIAL, "social"),
    LIST(video, NG_F_CAT_VIDEO, "video"),
    LIST(gaming, NG_F_CAT_GAMING, "gaming"),
    LIST(doh, NG_F_DOH, "doh"),
};

const char *ng_builtin_match(const ng_t *g, const char *domain) {
    for (size_t l = 0; l < sizeof(lists) / sizeof(lists[0]); l++) {
        if (!NG_FLAG(g, lists[l].flag)) continue;
        for (size_t i = 0; i < lists[l].n; i++) {
            if (ng_suffix_match(domain, lists[l].names[i])) return lists[l].label;
        }
    }
    return NULL;
}
