<p align="center"><img src="docs/images/citadel-mark.png" width="96" alt="Citadel"></p>

<h1 align="center">Citadel</h1>
<p align="center"><b>Your network, your rules.</b><br>
A fast, modern firewall for Windows 10 and 11, built on the Windows Filtering Platform.</p>

![Citadel main window](docs/images/main-window.png)

**[Watch the 70-second promo video](https://github.com/0x-stdout/Citadel-Network-Firewall/raw/main/docs/videos/Citadel-Promo.mp4)**

Citadel decides which apps on your PC may use the network. It adds its own filters to the
**Windows Filtering Platform (WFP)** — the filtering engine built into Windows — so the blocking is
enforced by Windows itself and, with permanent rules, keeps working after Citadel is closed.
It does not change or replace Windows Firewall; both run side by side.

## Features

| | |
|---|---|
| **Allow-list protection** | Only apps you approve reach the internet; everything else is blocked quietly. |
| **Quick modes** | Normal, Block everything, Allow all outgoing, and a 30-minute **Learning** mode. |
| **Tray icon** | Lives in the notification area; switch modes or open Citadel from there. |
| **Blocked-connection alerts** | Allow, block, decide later, or allow for 30 minutes — right from the pop-up. |
| **Timers** | Allow an app for 5 minutes up to 24 hours; it is blocked again afterwards. |
| **Rules editor** | Allow or block addresses, networks, ports, protocols and **website names**, per app or for all. |
| **Paths that survive updates** | One entry with `*` keeps matching every new version of an app. |
| **Local network only** | Let an app reach your printer or NAS, never the internet. |
| **Blocklists** | Built-in telemetry / update / app server lists. |
| **Threat lists** | One-click lists of **bad IP addresses** (Spamhaus DROP, Feodo Tracker, Emerging Threats, FireHOL, CINS Army, IPsum) and **scam / phishing / malware websites** (malware-filter) — updated daily, with an update pop-up to pause Citadel's filters and Windows Defender Firewall. |
| **App panel** | Click an app and a panel shows its icon, state, who signed it, where it lives, when it was added and its upload limit, with **Check access**, **Block / Allow** and **Delete** at the top. Filter the list with **All / Allowed / Blocked**. |
| **Check access** | Right-click any app to see why it can or can't connect — including what Windows really has installed — and fix out-of-date filters. |
| **System rules** | DNS, DHCP and other Windows essentials keep working out of the box. |
| **Services & Store apps** | Control Windows services and Microsoft Store (UWP) apps, not just programs. |
| **Live connections & open ports** | See what is talking to the network right now. |
| **Traffic** | Live download/upload graph and per-app traffic; upload speed limits per app. |
| **Packets log** | Every blocked connection with app icon, address and port; optional log file. |
| **Protection** | Password lock, tamper protection, start-up protection, port-scan protection, hosts-file watch. |
| **Private by design** | Profile stored encrypted for your Windows account; password-protected exports. |
| **Know what it is** | Blocked-connection pop-ups show the program's description, company, version, digital signature and the name of the address; right-click any program for **What is this program?** (web search) and **Check on VirusTotal** (SHA-256 fingerprint, nothing uploaded). |
| **Program signature checks** | ⚠ marks programs that are unsigned, have a broken signature or pose as core Windows files. |
| **Block whole countries** | One click adds a country's address ranges to the blocklist (40 countries, refreshed daily). |
| **Sortable tables** | Click any column heading on any tab to sort. |
| **Start with Windows** | Optional: opens quietly in the tray at sign-in, with full rights and no prompt. |
| **Comfortable** | Tabs in a sidebar with counts, dark theme by default (or light), adjustable text size, **11 languages**, IPv4 and IPv6. |

## Getting started

1. Run `citadel.exe`. Browsing works without special rights.
2. Click **Run as administrator** (top right) — changing filters needs administrator rights.
3. Allow the apps you use (tick them in **Apps**, or **Allow an open app…**), or switch on
   **Learning** mode for a while and let Citadel learn them.
4. Click **Enable filters**.

## Install

Download **Citadel-Setup.exe** from the [latest release](https://github.com/0x-stdout/Citadel-Network-Firewall/releases/latest)
and run it. Installing a newer one over an older one upgrades it. Windows may show a SmartScreen
warning because the installer is not code-signed. Citadel checks GitHub for new versions and tells
you when one is out (Settings → General → Updates).

## Releasing (for the maintainer)

Push to `main`. The GitHub workflow runs the tests, builds `citadel.exe`, wraps it in
`Citadel-Setup.exe` with Inno Setup and publishes release `v<version>` — but only when `version` in
`Cargo.toml` is new. Bump it and add a `CHANGELOG.md` section to ship.

Documentation:

| | Markdown | Web page |
|---|---|---|
| **User guide** — step by step | [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | [docs/index.html](docs/index.html) |
| **Feature reference** — every option, defaults and limits | [docs/FEATURES.md](docs/FEATURES.md) | [docs/features.html](docs/features.html) |
| **Comparison** with TinyWall, Fort, Portmaster, WFN | [docs/COMPARISON.md](docs/COMPARISON.md) | [docs/comparison.html](docs/comparison.html) |
| Release notes | [CHANGELOG.md](CHANGELOG.md) | |
| Security & privacy | [SECURITY.md](SECURITY.md) | |
| **Map** — how Citadel works on one page | [docs/images/citadel-map.png](docs/images/citadel-map.png) | |
| Developer notes | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/MECHANICS.md](docs/MECHANICS.md) | |

## Command line

```
citadel.exe                    open Citadel
citadel.exe -install           turn filters on
citadel.exe -install -temp     turn filters on until the next restart
citadel.exe -uninstall         undo everything Citadel changed (filters, hosts section, start-up task, limits)
citadel.exe -uninstall -purge  the same, and delete Citadel's settings, lists and logs
citadel.exe --tray             open hidden in the tray (used by Start with Windows)
```

If an uninstall ever leaves something behind, the PowerShell script [`tools/Citadel-Cleanup.ps1`](tools/Citadel-Cleanup.ps1)
([how to use it](tools/Citadel-Cleanup.md)) removes whatever is left. Run it as administrator, with `-CheckOnly` first to see what it would do.

## Where your data lives

`%APPDATA%\Citadel` — `profile.dat` (encrypted profile), `citadel.log` (optional packets log, encrypted),
`lists\` (downloaded threat lists). Website lists also add one marked section to Windows' hosts file. Portable mode: put an empty `citadel.ini` next to `citadel.exe`.
See [SECURITY.md](SECURITY.md).

## Building from source

Requirements: Windows 10/11, [Rust](https://rustup.rs) (stable, MSVC toolchain) and the
Windows 10/11 SDK (for the program icon resource).

```
cargo build --release
```

The program is written to `target\release\citadel.exe` (about **10 MB**, a single file — that's the one
to use and share). `cargo build` without `--release` makes a ~40 MB *test* build in `target\debug`,
unoptimized and full of developer information. Run the tests with `cargo test`.

Why about 10 MB? Citadel carries its own modern interface and Direct3D 12 renderer, PNG and icon handling, tray support, encryption
code and the two built-in Inter fonts (about 1.2 MB). Size settings: `opt-level = "s"`, full LTO, one codegen unit, `panic = "abort"`, stripped, and
only the Direct3D 12 graphics backend.
Developer notes: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MECHANICS.md](docs/MECHANICS.md).

## Folder layout

```
assets/      built-in rules, blocklist, icons
installer/   Inno Setup script for Citadel-Setup.exe
.github/     build-and-release workflow
docs/        user guide, feature reference, comparison (Markdown + HTML), architecture, mechanics, images, videos
exports/     your exported profiles (kept out of the source)
src/         source code
mechanics.json   values the build uses (read by Craft Anything)
```

## Credits

Citadel's built-in blocklist addresses come from the MIT-licensed
[WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) project; its built-in rules are written from
public RFCs and Microsoft's port documentation. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

Copyright © 2026 Mukhtar

Citadel is free software, released under the **GNU General Public License, version 3**
(GPL-3.0-only). See [LICENSE](LICENSE) for the full text. You may use, study, share and change
it; if you distribute a modified version, it must also be under the GPL-3.0 with its source code.
It comes with no warranty. The MIT-licensed blocklist data it includes can be used under the GPL-3.0.
