# Citadel: mechanics sheet

Reference values and behaviour of Citadel's firewall engine.

## What it is
A firewall front end for the Windows Filtering Platform (WFP). It installs its own
filters (its own provider and sublayer) and does not touch Windows Firewall.
Administrator rights are needed to change filters (Readme; manifest is `asInvoker`).

## Default settings
| Setting | Default |
|---|---|
| Block outbound connections for all (whitelist mode) | true |
| Block inbound connections for all | true |
| Allow loopback connections for all | true |
| Allow IPv6 | true |
| Notifications enabled | true |
| Notification sound | true |
| Silent when full-screen app | true |
| Timeout between similar notifications | 60 s (max 604800) |
| Packets log to file | false |
| Packets log interface | false (Citadel shows the log tab always) |
| Log size limit | 1024 kB; file is cleared when it reaches the limit |
| Check digital signatures | true (Citadel: not implemented, shown as unknown) |
| Show filenames only | true |
| Show search bar | true |
| Always on top | false |
| Dark theme | follows the system |
| Blocklist "Microsoft spying and telemetry" | 2 = block |
| Blocklist "Microsoft update" | 0 = disabled |
| Blocklist "Microsoft applications" | 0 = disabled |

Blocklist states: 0 disable, 1 allow, 2 block (three radio menu items per list).

## Filters
Layers: outbound = ALE_AUTH_CONNECT v4/v6, inbound = ALE_AUTH_RECV_ACCEPT v4/v6.
Order of strength (higher weight wins inside Citadel's sublayer):

| Filter | Action | Weight |
|---|---|---|
| Loopback + special/private ranges (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, 224/4, 255.255.255.255, ::1, fe80::/10, fc00::/7, ff00::/8 ...) when "allow loopback" | permit | 14 |
| IPv6 when "Allow IPv6" is off | block | 14 |
| Blocklist addresses (block state) | block | 13 |
| User rules with Block | block | 12 |
| System rules | permit | 10 |
| User rules with Allow | permit | 11 |
| Apps that are checked (allowed), outbound only | permit | 9 |
| Apps that are not checked (blocked), outbound only, only while the Learning quick mode runs (the catch-all is lifted then) | block | 9 |
| Catch-all outbound block (`BlockConnection`) when Block outbound | block | 8 |
| Catch-all inbound block (`BlockRecvAccept`) when Block inbound | block | 8 |

Rule format of the built-in rules (`assets/rules.txt`):
`;`-separated items, each a port (`53`), port range (`49152-65534`), address (`1.2.3.4`),
network (`224.0.0.0/4`), address range (`a-b`), address with port (`224.0.0.251:5353`,
`[ff02::fb]:5353`). Empty = any. Direction: 0 outbound, 1 inbound, 2 both.
Protocol numbers: 0 any, 1 ICMP, 2 IGMP, 6 TCP, 17 UDP, 58 ICMPv6.
Rule apps: `|`-separated; a name without a backslash is a Windows service.
`is_services` rules also apply to service hosts (Citadel: svchost.exe and System).

Built-in data (replaced in 1.1.1 with independently sourced data): 26 system rules and 9 ready-made
user rules written from the IETF RFCs and Microsoft's port documentation, and a blocklist of 1505 addresses
(167 telemetry, 374 update, 964 apps) taken from the WindowsSpyBlocker project (MIT) — stored in `assets/`.
See THIRD_PARTY_NOTICES.md. The filter weights and default settings further down describe Citadel's own design.

## Apps
- Apps are allowed (checked) or not; unchecked apps are blocked by the catch-all.
- Timers: allow an app for a while; when it runs out the app is unchecked and
  "Timer for application has been expired" is shown. Timer choices (Citadel's own): 5 min, 15 min, 1, 4, 12, 24 hr. The Timer menu is in the
  right-click menu of Apps, Services, UWP apps, Connections and Packets log. Timed apps get their own
  yellow-highlighted group "Apps with timer"; apps named in user rules are grouped as "Apps with your own rules (allowed)" or "(blocked)".
- Citadel itself, System, svchost, lsass and SppExtComObj are added and cannot be
  deleted (Citadel marks them as undeletable).
- Blocked apps that are not in the list are added automatically (unchecked) and a
  "Network connection was blocked" notice offers Allow / Block / Later.

## Packets log
One line per dropped packet: date, user, path, local address+port, remote address+port,
protocol, filter name, filter id, direction, Allowed/Blocked — 13 quoted CSV fields.

## Confirmations
- Enable: "This will deny network access to apps as defined by the current configuration. Continue?"
- Disable: "This will restore network access for all apps that are currently blocked. Continue?"
- Exit with filters on: "Installed filters will continue to work even if you exit. Continue?"
- Delete: "Delete selected item(s)?"

## Other features

Quick modes, learning (30 min), tray, password lock, tamper protection (15 s), start-up and port-scan protection, hosts-file watch (10 s), online blocklists (24 h), website names in rules (re-resolved every 60 s), path patterns, local-network-only apps, traffic per app, QoS upload limits, program signature checks (WinVerifyTrust), SHA-256 fingerprints for VirusTotal lookups, country blocking (ipdeny.com lists, daily), 11 languages, an update check (GitHub releases), and an optional scheduled task (*Citadel*, `citadel.exe --tray`) for Start with Windows. Values and sources are listed in `mechanics.json`; behaviour is described in [FEATURES.md](FEATURES.md).
