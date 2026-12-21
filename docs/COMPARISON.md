# Citadel compared with similar open-source firewalls

*December 2026. Other projects' features are taken from their own GitHub READMEs and websites;
"—" means not stated / unknown. ✔ = yes, ◐ = partly, ✖ = no.*

| Project | GitHub | Stars | License | How it filters | Interface |
|---|---|---|---|---|---|
| **Citadel 1.1** | (this project) | — | GPL-3.0 | Windows Filtering Platform, no driver | Rust / egui, ~8 MB single file |
| **TinyWall** | [pylorak/TinyWall](https://github.com/pylorak/TinyWall) | ~870 | GPL-3.0 | Windows Filtering Platform, no driver | .NET, tray-centred |
| **Fort Firewall** | [tnodir/fort](https://github.com/tnodir/fort) | ~3 900 | GPL-3.0 | Own kernel driver | Qt |
| **Portmaster** | [safing/portmaster](https://github.com/safing/portmaster) | ~14 500 | GPL-3.0 | Own kernel driver (WFP) + system service | Electron |
| **Windows Firewall Notifier** | [wokhansoft/WFN](https://github.com/wokhansoft/WFN) | ~640 | GPL-3.0 | Windows Firewall rules | WPF |

## Feature matrix

| Feature | Citadel | TinyWall | Fort | Portmaster | WFN |
|---|:-:|:-:|:-:|:-:|:-:|
| **Blocking** | | | | | |
| Block unknown apps (allow-list) | ✔ | ✔ | ✔ | ✔ | ✔ |
| No kernel driver needed | ✔ | ✔ | ✖ | ✖ | ✔ |
| Pop-up when an app is blocked | ✔ | ✖ *(by design)* | ✔ *(can pause the connection)* | ✔ | ✔ |
| Learning / auto-learn mode | ✔ | ✔ | ✔ | ✖ | ✖ |
| Quick modes (block all, allow outgoing…) | ✔ | ✔ | ✔ *(groups, time periods)* | ◐ | ◐ |
| Allow for a limited time (timers) | ✔ | ✔ | — | ✖ | ✔ |
| Rules by address, network, port, protocol | ✔ | ◐ | ✔ | ✔ | ✔ |
| Rules by website name | ◐ *(exact names)* | ◐ | ✔ *(wildcards)* | ✔ *(domains, countries)* | ✖ |
| App entries that survive updates (wildcard paths) | ✔ *(incl. Store apps)* | ✖ | ✔ | ◐ | ✖ |
| Local-network-only apps | ✔ | ✔ | ◐ | ✔ *(scopes)* | ✖ |
| Windows services & Store apps | ✔ | ✔ | ✔ | ✔ | ◐ |
| WSL support | — | ✔ | — | — | — |
| **Threat & privacy lists** | | | | | |
| Built-in Microsoft telemetry blocklist | ✔ | ✔ | ◐ | ✔ | ✖ |
| Online lists of bad IP addresses, auto-updated | ✔ | ◐ | ✔ *(zones)* | ✔ | ✖ |
| Scam / phishing / malware website lists | ✔ *(hosts file)* | ◐ | ✔ *(DNS)* | ✔ *(DNS)* | ✖ |
| Own secure DNS (DoH/DoT) resolver | ✖ | ✖ | ✔ | ✔ | ✖ |
| **Seeing what happens** | | | | | |
| Live connections / open ports | ✔ | ✔ | ✔ | ✔ | ✔ |
| Blocked-packets log | ✔ | ✔ | ✔ | ✔ | ✔ |
| Allowed-packets log | ◐ *(open TCP connections)* | — | ✔ | ✔ *(history, paid)* | — |
| Traffic per app / bandwidth graph | ✔ *(TCP IPv4)* | ✖ | ✔ | ✔ *(paid)* | ✔ |
| "Why is this app blocked?" diagnostic | ✔ *(Check access)* | ✖ | ✖ | ◐ | ✖ |
| Speed limits per app | ◐ *(upload only)* | ✖ | ✔ *(both ways)* | ✖ | ✖ |
| Per-app proxy | ✖ | ✖ | ✔ | ✖ | ✖ |
| **Protection** | | | | | |
| Password lock | ✔ | ✔ | ✔ | ✖ | ✖ |
| Tamper protection | ✔ | ✔ | ◐ | ◐ | ✖ |
| Start-up (boot-time) protection | ✔ | ✔ | ✔ | ◐ | ✖ |
| Port-scan protection | ✔ | ✔ | ✖ | ✖ | ✖ |
| Hosts-file protection | ✔ | ✔ | ✖ | ✖ | ✖ |
| App digital-signature checks | ✖ | ✔ *(impostor detection)* | — | ◐ | — |
| Encrypted settings on disk | ✔ | — | — | — | ✖ |
| Password-protected profile export | ✔ | — | — | — | ✖ |
| **Everyday use** | | | | | |
| Tray icon | ✔ | ✔ | ✔ | ✔ | ✔ |
| Dark theme / text size | ✔ / ✔ | — | ✔ / — | ✔ / — | — |
| Translations | ✖ *(English)* | ✔ | ✔ | ✔ | ✔ |
| Installer and update check | ✖ *(single file)* | ✔ | ✔ | ✔ *(automatic, signed)* | ✔ |
| Windows 7/8 | ✖ | — | ✔ | ✖ | — |
| 32-bit / ARM64 builds | ✖ / ✖ | — | ✔ / ✔ | — | — |

## Where Citadel leads

- **Check access** — the only one that shows, per app, what Windows really has installed and what blocked it, and repairs out-of-date filters.
- **Store apps that survive updates** — path patterns that also work inside the protected WindowsApps folder (Claude, etc.).
- **Threat lists without a driver** — one-click bad-IP and scam/phishing/malware lists, updated daily, with an update pop-up that pauses Citadel's filters and Windows Defender Firewall and reminds you to switch them back on.
- **Privacy of your own setup** — encrypted profile (Windows Data Protection) and password-protected exports (AES-256-GCM).
- **Most complete protection set without a driver** — password lock, tamper, start-up, port-scan and hosts-file protection together, plus learning mode, quick modes and a tray icon.

## Where others lead — ideas for Citadel 1.1

| Gap | Who has it | Effort |
|---|---|---|
| App digital-signature checks (warn about unsigned or impostor programs) | TinyWall | Medium — WinVerifyTrust per app |
| Translations | all others | Medium — move texts to language files |
| WSL support | TinyWall | Small–medium — rules for the WSL virtual network |
| Wildcard website rules (`*.example.com`) and secure DNS | Fort, Portmaster | Large — needs a local DNS resolver |
| Download speed limits, per-app proxy | Fort | Large — needs a driver or proxy |
| Installer and update check | Fort, Portmaster | Small–medium |
| ARM64 build | Fort | Small — Rust supports `aarch64-pc-windows-msvc` |
| Rules by country | Portmaster | Medium — needs a GeoIP list |

## Summary

Citadel is a driver-free Windows Filtering Platform firewall that offers most of what **TinyWall** and **Fort** are known for — learning mode, quick modes,
password lock, hosts protection, wildcard app paths, traffic per app and auto-updating threat lists —
in a modern interface. Portmaster and Fort go further on DNS-level filtering and speed control because
they ship their own kernel drivers; Citadel deliberately avoids a driver, so it needs no driver signing,
works with Memory Integrity (HVCI) on, and can't crash Windows.
