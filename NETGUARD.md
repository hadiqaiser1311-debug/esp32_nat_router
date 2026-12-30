# NetGuard: ad blocking, parental controls and client protection

Everything is **off by default**. Configure it on the web page `http://192.168.4.1/guard`
(button "Ad Block") or with the `guard` command on the serial or SSH console.

## Quick start: block ads

    guard on ads
    guard on trackers
    guard on malware
    guard on doh
    guard on dot
    guard check doubleclick.net

`doh` and `dot` matter: a browser or phone using encrypted DNS skips the router's ad
blocking. These switches block the common encrypted DNS providers, not every one.
After turning blocking on, reconnect the device (or wait) so its DNS cache expires.

## What DNS blocking cannot do

- Ads served from the same domain as the content (YouTube video ads, most social media
  feed ads) cannot be blocked by any DNS blocker.
- The built-in lists are small (about 130 ad, tracker and miner domains). For wide
  coverage import a list: web page, "Import blocklist". The limit is **1000 domains**,
  so pick a short "top ad domains" list, not a 100,000 line one.

## Features

| # | Feature | Command |
|---|---------|---------|
| 1 | Ad blocking | `on ads` |
| 2 | Subdomains of a blocked name are blocked | automatic |
| 3 | Tracker and telemetry blocking | `on trackers` |
| 4 | Malware / cryptominer blocking | `on malware` |
| 5 | Block social media | `on social` |
| 6 | Block video streaming | `on video` |
| 7 | Block gaming services | `on gaming` |
| 8 | Custom blocked domains (24) | `block` / `unblock <domain>` |
| 9 | Allowlist (24) | `allow` / `unallow <domain>` |
| 10 | Import hosts, plain or `\|\|domain^` lists | web page |
| 11 | Keyword blocking | `keyword add\|del <word>` |
| 12 | Whole TLD blocking | `tld add\|del zip` |
| 13 | Reply with 0.0.0.0 or NXDOMAIN | `mode zero\|nxdomain` |
| 14 | AAAA and HTTPS records of blocked names answered too | automatic |
| 15 | Block punycode look-alike domains | `on punycode` |
| 16 | Block DNS ANY queries | `on noany` |
| 17 | Local DNS names (12) | `dns add nas.home 192.168.4.50` |
| 18 | DNS rebinding protection | `on rebind` |
| 19 | Allow only one DNS server | `dnslock 9.9.9.9` |
| 20 | Block DNS-over-TLS | `on dot` |
| 21 | Block common DNS-over-HTTPS services | `on doh` |
| 22 | Pause ad blocking for a while | `snooze 10` |
| 23 | Exempt one device from blocking | `bypass <mac> on` |
| 24 | DNS statistics | `stats` |
| 25 | Top blocked domains | `top` |
| 26 | Recent query log | `log` |
| 27 | Per-device query counters | `clients` |
| 28 | Test whether a domain is blocked | `check <domain>` |
| 29 | Security event log | `events` |
| 30 | Dropped packet counters by reason | `stats` |
| 31 | Pause one device's internet (optionally timed) | `pause <mac> [min]` |
| 32 | Pause everyone | `pause all [min]` |
| 33 | Bedtime for the whole network | `schedule all 22:00 06:00 [days]` |
| 34 | Schedule per device | `schedule <mac> 22:00 06:00` |
| 35 | Speed limit per device | `limit <mac> 2000` (kbit/s) |
| 36 | Shared speed limit | `limit all 8000` |
| 37 | Daily data quota per device | `quota <mac> 500` (MB) |
| 38 | Guest isolation from private networks (all or one) | `on isolate`, `isolate <mac> on` |
| 39 | Only admin devices reach web UI / SSH | `admin <mac> on`, then `on adminlock` |
| 40 | Source IP spoofing block | `on antispoof` |
| 41 | ARP spoofing of the router blocked | `on arpguard` |
| 42 | Rogue DHCP server block | `on roguedhcp` |
| 43 | Invalid TCP flag (scan) block | `on tcpflags` |
| 44 | New connection rate limit | `rate conn 50` |
| 45 | Port scan detection | `on portscan` |
| 46 | DNS query rate limit | `rate dns 30` |
| 47 | Block IPv6 frames | `on noipv6` |
| 48 | Block QUIC | `on noquic` |
| 49 | Block outgoing SMTP port 25 | `on nosmtp` |
| 50 | Block Telnet | `on notelnet` |
| 51 | Block SMB / NetBIOS | `on nosmb` |
| 52 | Block BitTorrent (common ports and signatures) | `on notorrent` |
| 53 | Block common VPN protocols | `on novpn` |
| 54 | Block outgoing ping | `on noping` |
| 55 | Block SSDP | `on nossdp` |
| 56 | Wake-on-LAN | `wol <mac>` |
| 57 | Web dashboard | `/guard` |
| 58 | JSON statistics | `/api/guard-stats` |

All commands start with `guard`, for example `guard on ads`.

## Limits and behaviour

- Schedules need the clock. It is set from the internet (SNTP); set your zone with `set_tz`.
  Until the clock is set, schedules are not enforced.
- Timed pauses, snooze, statistics and quota usage reset on reboot. Settings persist.
- Admin devices are exempt from `pause all`, bedtime and isolation.
- MAC based rules can be evaded by a device that changes its MAC address. Turn off
  "private Wi-Fi address" on the device, or combine with `set_ap_known_only`.
- Device-to-device traffic on the access point is switched by the Wi-Fi driver and is
  not filtered.
- `rebind` can block names that your upstream router resolves to private addresses;
  add those with `allow`.
- `novpn`, `notorrent` and `doh` match well known ports and addresses and can be evaded.
- Set a web password. Without one anyone on the network can change these settings.
- Memory: about 10 KB of heap once any feature is used, plus 4 bytes per imported domain.

## Tests

    test/host/run.sh     # 138 engine tests, AddressSanitizer + UBSan, includes fuzzing
    test/qemu/run.sh     # device code in Espressif QEMU: flash storage, packets, web page
