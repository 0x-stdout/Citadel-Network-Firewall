# Citadel architecture

Rust, single executable, Windows 10/11 x64. UI with eframe/egui 0.37; Windows APIs through
`windows-sys` 0.61.

## Map

![Map of how Citadel works: your choices become Windows filters and blocked attempts come back as pop-ups; filter weights; background timers; protection; where the lists come from; how a new version reaches you](images/citadel-map.png)

## Source files

| File | Responsibility |
|---|---|
| `src/main.rs` | Command line (`-install`, `-uninstall [-purge]`, `--screenshot`), window options. |
| `src/cleanup.rs` | Everything Citadel changes on a PC and the code that undoes it (filters, hosts section, start-up task, QoS limits, Defender marker, data folders); run by `-uninstall`. |
| `src/activity.rs` | `activity.txt`: the timed, line-by-line log of what Citadel did. |
| `src/model.rs` | Data: `AppEntry`, `Rule`, `Settings`, `Profile`; rule syntax parser; path patterns; website names; threat-list parsing and presets (`IP_LIST_PRESETS`, `DOMAIN_LIST_PRESETS`, private-range filter); encrypted load/save. |
| `src/plan.rs` | Pure translation of a profile into `FilterSpec`s (layer, weight, block/permit, conditions) and `Special` filters. Unit-tested. |
| `src/wfp.rs` | Windows Filtering Platform: provider/sublayer, transactional install/uninstall, conditions, special filters (boot-time, ICMP error, silent drop), blocked-packet subscription, `filters_for_app` (Check access). |
| `src/sys.rs` | Rights and relaunch, services, Store apps (incl. package roots), running processes, connections, process paths, file dialogs, icons, DPAPI, CNG (PBKDF2, AES-GCM), lock hashes. |
| `src/extras.rs` | Traffic counters (GetIfTable2, TCP extended stats), open windows, hosts file (watch, restore, Citadel's marked blocklist section), list downloads (**WinHTTP**, in-process), Windows Defender Firewall on/off (`netsh advfirewall`) and Control Panel/Windows Security pages, QoS upload limits (PowerShell). |
| `src/features.rs` | Quick modes, learning, lock, tamper protection, periodic re-resolution, hosts watch, threat lists (both panels, update pop-up, restore pop-up), Check access, Traffic tab, extra dialogs, Protection settings page. |
| `src/tray.rs` | Tray icon and menu (tray-icon crate). |
| `src/app.rs` | App state, background ticks, header, sidebar (the tab list), status bar, menus, actions. |
| `src/views.rs` | The list tabs, including the Apps filter buttons and the app panel. |
| `src/dialogs.rs` | Notification card, rule editor, settings, about, confirmations, export/import. |
| `src/sig.rs` | Program digital-signature checks (`WinVerifyTrust` with catalog fallback), in the background; unsigned / invalid / impostor warnings. |
| `src/about.rs` | "What is this program?": version-resource info (description, company, version), program kind, reverse-DNS name of a remote IPv4 address, SHA-256 fingerprint (CNG), web-search and VirusTotal addresses. |
| `src/i18n.rs`, `assets/lang/*.txt` | Translations: the English text is the key (`i18n::t`), one tab-separated file per language (11 languages); a unit test keeps every file's keys identical. |
| `src/update.rs` | Update check against the GitHub releases API and the update bar. |
| `src/theme.rs` | Colours (Citadel navy/blue), the bundled Inter fonts, logo, and the rounded check box and radio button widgets used everywhere. |
| `build.rs`, `citadel.rc` | Embeds `assets/citadel.ico` as the program icon, and the details on the Details tab of citadel.exe's Properties (description, file and product version taken from `Cargo.toml`, product name, copyright). `citadel.rc` is the template; `build.rs` fills it in. |

## Filter model

Weights inside Citadel's sublayer (higher wins), Citadel's own layer order:

| Weight | Filters |
|---|---|
| 15 | Loopback in "Block everything"; start-up loopback permit |
| 14 | Loopback & local-network permits; IPv6 block; "Block everything"; port-scan filters |
| 13 | Blocklists (built-in and online) |
| 12 | User block rules |
| 11 | User allow rules |
| 10 | System rules |
| 9 | Allowed apps (outbound), local-network-only apps |
| 8 | Catch-all outbound/inbound block; start-up block |

Layers: `ALE_AUTH_CONNECT_V4/V6` (outbound) and `ALE_AUTH_RECV_ACCEPT_V4/V6` (inbound);
port-scan protection also uses `OUTBOUND_ICMP_ERROR_V4/V6` and `INBOUND_TRANSPORT_V4/V6_DISCARD`
with the built-in silent-drop callouts.

Path patterns (`*`, `?`) are expanded by `model::expand_app`: a folder walk, plus
`sys::candidate_files` for folders that can't be listed (WindowsApps) — Store package roots from
`HKCU\...\AppModel\Repository\Packages\*\PackageRootFolder` and paths of running processes.

Safety rules in `plan.rs`: a rule naming apps whose patterns match nothing, or website names that
resolve to nothing, is skipped — never widened to "every app" / "any address".

## Background work (`App::logic`, runs even when hidden in the tray)

| Every | Work |
|---|---|
| frame | Install results, blocked-packet events, tray actions |
| 1 s | Timers, learning end, traffic samples (Traffic tab) |
| 3 s | Connections (Connections tab); 1 s while Learning |
| 10 s | Hosts file |
| 15 s | Tamper check |
| 60 s | Re-expand path patterns and re-resolve website names; re-apply if changed |
| 1 h | Threat lists older than 24 h are refreshed (address lists → filters re-applied; website lists → hosts section rewritten, DNS cache flushed) |

## Tests

`cargo test` — rule parsing, built-in data, filter plans (default, modes, local-network-only,
safety skips), patterns, website names, threat lists (private ranges skipped, hosts-format parsing),
hosts-section replace/remove, DPAPI and password encryption.

Live checks (`cargo test <name> -- --ignored --nocapture`): `claude_pattern_on_this_pc`,
`recommended_lists_download` (all nine presets), `winhttp_download_large_list`, `diagnose_app`
(`CITADEL_APP=brave`).

## Build size

Release profile: `opt-level = "s"`, fat LTO, one codegen unit, `panic = "abort"`, stripped; eframe with
only wgpu's Direct3D 12 backend (no Vulkan/GL/Metal/WebGL) → about 10 MB. The Inter Regular and
SemiBold fonts are built into the program (`assets/fonts/`, SIL OFL licence); symbol glyphs come from
Windows' `seguisym.ttf` / `seguiemj.ttf` at run time.

## Craft Anything hooks

`--screenshot <file.png>` draws ~120 frames, saves the window to a PNG and exits (no filters
touched, profile not saved). Environment variables steer it: `CITADEL_TAB=<tab>` (e.g. `blocklist`) starts on that tab, `CITADEL_SELECT=first` (or part of a path) selects one app so the app panel shows, `CITADEL_SIZE=1000x700` sets the window size, and `CITADEL_SETTINGS=<page>` (e.g. `filtering`) opens the Settings window on that page. `mechanics.json` lists the values and their sources; the detailed
derivation is in [MECHANICS.md](MECHANICS.md).
