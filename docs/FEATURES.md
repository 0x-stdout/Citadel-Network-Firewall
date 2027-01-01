# Citadel: complete feature reference

Citadel is a firewall for Windows 10 and 11 (64-bit). It controls which apps may use the network by
adding its own filters to the **Windows Filtering Platform (WFP)**, the filtering engine built into
Windows. Blocking is enforced by Windows itself, works alongside Windows Firewall, and — with
permanent rules — keeps working after Citadel is closed.

This document lists **every option** in Citadel 1.8, where to find it, and what it does.
For a guided walk-through, see the [User guide](USER_GUIDE.md).

**Contents**
1. [How protection works](#1-how-protection-works)
2. [Header and status bar](#2-header-and-status-bar)
3. [Quick modes](#3-quick-modes)
4. [Menus](#4-menus)
5. [Tabs](#5-tabs)
6. [Right-click menus](#6-right-click-menus)
7. [Blocked-connection notification](#7-blocked-connection-notification)
8. [Rule editor and rule syntax](#8-rule-editor-and-rule-syntax)
9. [Settings](#9-settings)
10. [Tray icon](#10-tray-icon)
11. [Security and privacy](#11-security-and-privacy)
12. [Command line](#12-command-line)
13. [Keyboard and mouse](#13-keyboard-and-mouse)
14. [Files and folders](#14-files-and-folders)
15. [Defaults](#15-defaults)
16. [Requirements and limits](#16-requirements-and-limits)

---

## 1. How protection works

| Part | Behaviour |
|---|---|
| **Allow-list** | With *Block outbound connections for all* on (default), only allowed apps and allow-rules can connect out. |
| **Inbound** | With *Block inbound connections for all* on (default), nothing can connect in unless a rule allows it. Allowed apps are allowed **outbound**. |
| **Loopback & local network** | *Allow loopback connections for all* (default on) always allows this PC talking to itself and the private ranges (127.x, 10.x, 172.16–31.x, 192.168.x, link-local, multicast). |
| **Order of strength** | Loopback → blocklists → your block rules → your allow rules → system rules → allowed apps → block-everything-else. A block in a stronger layer always wins. |
| **Permanent / temporary** | Permanent rules survive closing Citadel and restarting Windows; temporary rules end at the next restart. |
| **Own provider** | Every filter belongs to Citadel's own WFP provider, so *Disable filters* removes exactly what Citadel added. |
| **Administrator** | Viewing works for everyone; changing filters, the packets log, per-app traffic and protections need administrator rights. *Run as administrator* restarts Citadel elevated. |

## 2. Header and status bar

| Element | What it does |
|---|---|
| Shield logo, *Citadel — Network firewall* | — |
| **Filter state pill** | *Filters are enabled* (green), *disabled* (red), *Applying filters…* (amber). *(last known)* appears when Windows only reports the real state to administrators. |
| **Quick-mode picker** | Normal / Block everything / Allow all outgoing / Learning (with time left). See section 3. |
| **apps allowed · rules on** | Counts (shown when there's room). |
| **i** button | Round button left of the counts (when there's room). A switch for the tab explanations: pressed in (filled) = they pop up when you point at a tab in the sidebar, out = they don't. Off by default. See section 5. |
| **Run as administrator** / **Administrator** | Restart elevated / you are elevated. |
| **Enable filters / Disable filters** | Installs or removes all filters (asks to confirm). |
| **Lock bar** | When a password lock is set: *Citadel is locked — Unlock…* or *Unlocked — Lock now*. |
| **Status bar** | Filter state · blocking mode · packet watch state · **Text size A- 115% A+** (click the % to reset) · version. |

On a narrow window the header and status bar shorten instead of overlapping: the header shows *Run as admin* in place of *Run as administrator* and drops *(last known)*, and the status bar drops the packet-watch text. Citadel opens at 1400 × 800 pixels; the smallest window is 1000 × 560.

## 3. Quick modes

Available in the header and the tray menu.

| Mode | Effect | Notes |
|---|---|---|
| **Normal** | Your apps and rules decide. | |
| **Block everything** | Every connection in and out is blocked, except this PC talking to itself (and the local network if loopback is allowed). | Strongest filter; overrides all allows. |
| **Allow all outgoing** | The outbound catch-all is lifted: every app may connect out. | Blocklists, block rules and the inbound block still apply. |
| **Learning** | Like *Allow all outgoing* for **30 minutes**; every *new* app seen connecting is ticked as allowed. Checked every second. An app that is already in the list keeps its state: one you blocked stays blocked (Citadel holds it with a filter of its own while Learning runs) until you allow it. TCP apps count when they have a remote connection; UDP-only apps (such as QUIC) count when they have a UDP socket open on the network (not loopback only), which shows the app uses the network but not that it sends data. Then Citadel returns to Normal and blocks what it didn't learn. | Needs filters on; a message tells you how many apps were learned. The first *Enable filters* on a brand-new profile starts a **5-minute** Learning (after a message explaining it), once only. |

Modes chosen while filters are off are saved and take effect when you enable filters.

## 4. Menus

### File
| Item | Effect |
|---|---|
| Settings… | Opens Settings (section 9). |
| Import profile… | Reads a `.citadel` (asks for its password) or `.json` profile and replaces the current one. |
| Export profile… | Saves your apps, rules and settings: **password-protected** `.citadel` (default) or **readable** `.json` (with a warning). *Show password* and *Cancel* available. |
| Exit | Quits Citadel (confirms if filters or timers are active). |

### Edit
| Item | Effect |
|---|---|
| Allow an open app… | Lists open windows with their app icon and path; **Allow** gives that app network access. |
| Add app… | Pick a program file to add to the Apps list. |
| Create rule… | New user rule. |
| Purge unused apps | Removes apps that are blocked, have no rules and whose file no longer exists. |
| Purge timers | Ends all timers. |
| Refresh | Reloads services, Store apps and connections. |

### View
| Item | Effect |
|---|---|
| Show filenames only | Names instead of full paths in lists. |
| Show search bar | Shows/hides the search box. |
| Show tab hints | Shows/hides the short explanation that pops up when you point at a tab (the round **i** in the header does the same). Off by default. |
| Always on top | Keeps the window above others. |
| Theme | Follow Windows · Light · Dark. |
| Text size | Larger (Ctrl +) · Smaller (Ctrl −) · Reset (Ctrl 0) · 90 %–200 % presets. |

### Settings (quick switches)
Block outbound for all · Block inbound for all · Allow loopback for all · Allow IPv6 for all ·
each built-in blocklist (Disable / Allow / Block) · Turn off system rules · Enable notifications ·
Log blocked packets to a file · All settings…

### Help
**Quick guide to the tabs** (a balloon with the explanation for every tab; click elsewhere or press Esc to close it) · Open data folder · About Citadel (what it does, the feature list, and links to the project pages on GitHub: user guide, release notes, features, how it works, architecture, security, comparison, licence, third-party notices, source code).

## 5. Tabs

The tabs are a list down the **left side** of the window, in two groups: **Apps and rules** (Apps, Services, UWP apps, System rules, User rules) and **Network** (Blocklist, Connections, Traffic, Packets log). Each name has its count beside it, and the selected tab has a curved accent marker. The round **i** in the header switches a short explanation of each tab on or off when you point at it (off until you switch them on; also in **View** and Settings), and **Help → Quick guide to the tabs** shows the explanations for every tab at once. Every tab has a **Search** box (when shown).

**Sorting.** Click any table heading to sort: first click A–Z (or smallest first), second Z–A, third back to the normal order. The ✔ heading sorts allowed items first. Works on Apps (inside each group), Services, UWP apps, System rules, User rules, Blocklist, Connections, Traffic and the Packets log.

### Apps
Above the list, three buttons — **All**, **Allowed**, **Blocked** — each with a count, show only those apps. The toolbar wraps onto a second line when the window is narrow.

Groups: **Apps with internet access**, **Apps with timer** (yellow rows, time left), **Apps with your own rules (allowed)**, **Apps with your own rules (blocked)**, **Apps without internet access** — each with *n/total*.

| Column / control | Meaning |
|---|---|
| Tick box | Allowed or not. Double-click a row does the same. |
| Name | App icon (from the program), name; 🔒 = needed by Windows/Citadel (can't delete); 🔕 = notifications off; tags **any version · N matches** (red when no match), **LAN only**, **↑ N KB/s**. Hover: full path, or the files an "any version" pattern matches right now. Red name = file not found. |
| Path · Added · Time left · Rules | As named. Added reads like *18 Dec 2026, 21:57*. The Path column takes whatever width is left, so the table fits the window. |
| Toolbar | Allow selected · Block selected · Delete · **Allow an open app…** · Add app. |

**App panel.** Select exactly one app and a panel opens on the right:

| Part | Meaning |
|---|---|
| Icon, name, state | **Allowed** (green) or **Blocked** (red). Tags: **Timer**, **LAN only**, **any version**. |
| **Check access…** · **Block** / **Allow** · **Delete** | Same as the right-click menu. Delete is greyed out for entries Windows or Citadel needs (🔒). |
| Signature | *Signed by …*, *Not signed*, or *Invalid signature: reason*; *Checking…* while it is looked up. |
| Location · Added | Full path and the date it was added. |
| Speed limit | The upload limit in KB/s, or *No limit*. |
| 🔎 Search the web for this app · 🛡 Check on VirusTotal | Same as the right-click items; only the file's SHA-256 fingerprint is used, never the file. |

The panel is hidden when two or more apps are selected (**Ctrl + click**) and when the window is too narrow for it. It fits in Citadel's default window size; a larger text size needs a wider window. The details below the buttons scroll on a short window.

### Services
All Windows services: tick to allow, display name, service name, Running/Stopped, rules. Toolbar: Refresh.

### UWP apps
Microsoft Store apps for this user: tick to allow, name, package, rules. Toolbar: Refresh.

### System rules
Built-in rules that keep Windows working (26): DNS client, DHCP client, time synchronisation (NTP), network connectivity check (NCSI), certificate and revocation checks, sign-in and directory services (LSASS), multicast group membership (IGMP), local name lookup (LLMNR), multicast DNS, device discovery (SSDP, both directions), web services discovery and its events, UPnP device host — **on by default**; Windows Update services, Microsoft account sign-in, file sharing (SMB, both directions), NetBIOS (both directions), Remote Desktop (both directions), network management (SNMP), VPN tunnelling (IKE, NAT-T, L2TP), printing (LPD and IPP) and volume activation (KMS) — **off by default**. Tick to enable; double-click to view and **add apps** to a system rule.

### User rules
Your rules (9 ready-made ones start disabled: Web (HTTP and HTTPS), QUIC (HTTP/3), DNS, Email (IMAP, POP3, SMTP), File transfer (FTP), Secure shell (SSH), Telnet, Ping (ICMPv4), Ping (ICMPv6)). Columns: on/off, Name, Allow/Block, Rule, Direction, Protocol, Apps. Toolbar: Add rule · Edit · Delete.

### Blocklist
The whole tab scrolls (scroll bar always shown); the table of built-in addresses scrolls on its own inside it.
- Three built-in lists with **Disable / Allow / Block**: Microsoft spying and telemetry (167 addresses, *Block* by default), Microsoft update (374), Microsoft applications (964). These come from the WindowsSpyBlocker project (MIT licence, lists dated May 2022), so they may be out of date; the online threat lists are updated daily.
- **Bad IP addresses** (online lists, blocked by Citadel's filters for every app while filters are on). **Recommended lists** in one click:

  | List | What it holds | Size |
  |---|---|---|
  | Spamhaus DROP | Networks run by criminals and spammers | ~1 800 networks |
  | abuse.ch Feodo Tracker | Active botnet command servers | small |
  | Emerging Threats compromised | Hacked machines attacking others | ~1 800 |
  | FireHOL Level 1 | Combined attackers and malware hosts | ~4 600 |
  | CINS Army | Addresses with a poor reputation | ~15 000 |
  | IPsum level 3 | Seen in 3 or more threat lists | ~21 000 |

  Or paste any list address (one IP address or network per line; `#`/`;` comments allowed). Private and local-network ranges in a list are always skipped, so a list can never cut you off from your own network.
- **🌍 Block a country** (the dropdown in the *Bad IP addresses* card, 40 countries): adds that country's IPv4 address ranges (ipdeny.com) as an online list, so every app is blocked from reaching them while filters are on. It refreshes daily like the other lists; remove it with ✕. Blocking a country also blocks that country's websites, CDNs and services you may use.
- **Bad websites — scam, phishing, malware** (online lists of website names, blocked through Windows' **hosts file**; administrator). Recommended: Phishing sites (malware-filter, ~15 000) and Malware sites (malware-filter, ~2 700). **Size limit:** all website lists together may hold at most **30 000 names**, because Windows' DNS Client service re-reads the whole hosts file whenever it or the network changes, and a file of a few megabytes stalls name lookups (and so the internet) for minutes. Lists are taken smallest first and each is used whole or not at all; a list that doesn't fit is left out and its row says *Not used: … too many for the hosts file*. Citadel keeps its own marked section in the hosts file, rewrites it after every update, removes it when the last list is removed, approves its own change for hosts-file protection and clears Windows' DNS cache. The tag shows how many sites are blocked. Browsers set to use their own secure DNS (DNS over HTTPS) may bypass the hosts file.
- Both kinds refresh **daily** by themselves (checked hourly); **Update now** downloads at once; ✕ removes a list. Status shows the count, the last update or the error.
- Lists are downloaded **by Citadel itself** (Windows' WinHTTP inside `citadel.exe`, which Citadel always allows), so Citadel's own filters never block an update; big lists get up to 5 minutes between pieces.
- **Before updating** (Update now, or adding a list) a pop-up offers two buttons: **Disable filters** (Citadel) and
  **Turn off Defender Firewall** (Windows Defender Firewall, all networks). If Windows doesn't allow the firewall to be
  switched from Citadel (not administrator), Control Panel opens at *Turn Windows Defender Firewall on or off*; *Open
  Windows Defender Firewall* opens it directly. If it was already off, Citadel leaves it off afterwards. Both are
  optional. When the update finishes, Citadel offers **Enable Citadel filters** and **Turn Defender Firewall back on**.
- Table of every built-in address with its list and state.

### Connections
Every TCP/UDP connection (IPv4 and IPv6): app icon, protocol, local, remote, state, **Access** (Allowed · Allowed · any version · Blocked · —), path. Updates every 3 s. **Open ports only** shows listening TCP ports and bound UDP ports.

### Traffic
- Live **download/upload graph** (all physical adapters, last 2 minutes) with current speeds and, beside each, the **total** downloaded and uploaded (Windows' own counter for all adapters, since they started — usually at boot).
- **Per-app table** (administrator): download and upload speed, received, sent, number of connections, upload limit. Counting starts when the tab first sees a connection.

### Packets log
Every connection Windows blocked (administrator): date, app (with icon), direction, remote, local, protocol, filter name. Toolbar: **Write to a file**, **Export log…** (or Open log file when encryption is off), Clear, **Show allowed connections**, **Only Citadel's blocks** (hides packets dropped by Windows Firewall or other filters). Traffic that belongs to no program — ping and other ICMP messages from Windows' network stack — shows as **Windows (no app)** with a Windows logo, and the kernel as **System (Windows)**; ICMP has no ports, so none are shown. New entries wait while a right-click menu is open.

**Show allowed connections** (off by default) also lists connections that are open right now, tagged **Allowed** and labelled *Open connection*. They come from the live connection table (TCP, about every 3 s), so no Windows audit setting is needed; connections to this PC itself are left out and very short connections can be missed. Right-click an allowed row to block that app.

## 6. Right-click menus

| Where | Items |
|---|---|
| **Apps** | Allow/Block network access · **Check access…** · **Timer** (Disable timer, 5 min, 15 min, 1 hr, 4 hr, 12 hr, 24 hr) · **Local network only** · Create rule… · **🔎 What is this program?** · **🛡 Check on VirusTotal** · **Match any version (survives updates)** · **Edit path…** · **Upload speed limit…** · Disable/Enable notifications · Open containing folder · Copy path · Delete |
| **Services**, **UWP apps** | Allow/Block network access · Timer · Create rule… · Copy name (services) |
| **System / User rules** | Enable/Disable rule · View / add apps… (system) or Edit… · Delete (user) |
| **Connections** | Allow network access · Block network access · **Check access…** · Timer · **🔎 What is this program?** · **🛡 Check on VirusTotal** · Add to apps list · Open containing folder · Copy |
| **Traffic** | Upload speed limit… · **🔎 What is this program?** · **🛡 Check on VirusTotal** |
| **Packets log** | **Show in list** · **Check access…** · Timer · **🔎 What is this program?** · **🛡 Check on VirusTotal** · Allow network access · Create rule for this address… · Copy |

**🔎 What is this program?** opens a web search for the program's file name in your browser. **🛡 Check on VirusTotal** opens VirusTotal with the file's **SHA-256 fingerprint**, which Citadel works out on this PC (the file itself is never uploaded; "not found" there means nobody has uploaded that file yet). The VirusTotal item is greyed for a moment while the fingerprint is prepared, and is missing for files Citadel can't fingerprint (missing or over 300 MB). Both need a real file path, so Services and Store apps don't have them.

**Check access…** (Apps, Connections, Packets log) explains whether an app can connect: how it is allowed (ticked, timer
with time left, pattern, LAN only), the quick mode, **which Citadel filters Windows has installed for it right now**
(administrator), and its recent blocks with the filter that stopped them (Citadel, a blocklist, or another firewall). If an
allowed app is missing from the installed filters, Citadel re-applies them on the spot. If filters ever fail to update,
the status bar shows **⚠ Filters not updated — click to retry** until they do.

**Edit path…** accepts `*` (any text) and `?` (one character) and lists the files that match as you type.
**Upload speed limit…** offers No limit, 64 KB/s, 256 KB/s, 1 MB/s, 5 MB/s or a custom value; Windows can only limit **uploads**. The limit matches the program's full path (for an *any version* entry, every file it matches when you apply the limit; apply it again after an update), and it is removed when the app is deleted or purged.

## 7. Blocked-connection notification

Shown at the bottom right when an app that isn't allowed is stopped by the "block everything else" filter
(the app is also added to the Apps list as blocked).

| Button / link | Effect |
|---|---|
| **Allow** | Allow the app permanently. |
| **Block** | Keep it blocked and stop notifying. |
| **Later** | Dismiss; ask again later. |
| Allow for 30 minutes | Timer. |
| Create rule… | Rule for this app and address. |
| Don't notify for this app | Mute it. |

Shows the **program's description, company and version** (read from the file), its kind (Part of Windows, Installed program, Microsoft Store app, a program in a user folder…), whether it is **digitally signed** (and by whom, or a ⚠ warning), the address, its **Name** (reverse-DNS lookup of the remote IPv4 address, where one exists), port and protocol, direction and time; *+N* when more are waiting. Two links, **🔎 What is this program? (web search)** and **🛡 Check on VirusTotal**, help you decide before you click Allow (see section 6).

If Citadel is minimised or hidden in the tray when a new app is blocked, the window comes forward and the taskbar button flashes (Settings → Notifications → *Show Citadel when a new app is blocked while it is minimised or in the tray*; Windows may refuse to take focus, in which case the taskbar button flashes).
Same app at most once per *timeout* (default 60 s). With the password lock on, only *Later* works without unlocking.

## 8. Rule editor and rule syntax

Fields: **Name** · **Action** (Allow/Block) · **Direction** (Outbound/Inbound/Both) · **Protocol** (Any, TCP, UDP, ICMP, ICMPv6, IGMP, GRE) · **Family** (Any/IPv4/IPv6, for port-only rules) · **Remote** · **Local** · **Enabled** · **Apps** (searchable; none = all apps).

| Item | Example |
|---|---|
| Port / port range | `443` · `8000-8080` |
| Address / network / range | `1.2.3.4` · `10.0.0.0/8` · `40.90.23.0-40.90.23.255` |
| Address with port | `224.0.0.251:5353` · `[ff02::fb]:5353` |
| IPv6 network | `fe80::/10` |
| **Website name** | `example.com` · `example.com:443` |

Separate items with `;`. Empty = any. Mistakes show *Syntax error in rule!* with the reason.
Website names are resolved when filters are applied and re-checked every minute; `*.example.com` is not supported.
A rule whose apps or names currently match nothing is **skipped**, never widened to "all".
An **allow** rule with no apps, no addresses, no ports and any protocol would let every app connect anywhere (switching
blocking off): the editor refuses to save it, older ones are **ignored** and tagged *⚠ ignored: allows everything*, and
allow rules with no app ticked are tagged *all apps*. Check access lists such rules too.

## 9. Settings

Every page scrolls, and the window has **OK** and **Cancel** buttons: changes take effect as you make them, **OK** keeps them, **Cancel** (or ✕) puts back the settings from when the window opened. (The *Start with Windows* task is changed at once and isn't undone by Cancel.)

### General
Text size (75–250 %) · **Encrypt the saved profile (recommended)** · Always on top · Show filenames only · Show search bar · Show tab hints · Theme (dark by default on a new install) · **Language** (English, Español, Français, Deutsch, Português, Italiano, Türkçe, Nederlands, Polski, Bahasa Indonesia, Русский; AI-assisted translations; Arabic, Urdu, Punjabi, Hindi and Chinese/Japanese/Korean are not available yet) ·
**Startup: Start Citadel when Windows starts** (creates a scheduled task called *Citadel* that runs at sign-in with full rights, so there is no prompt, and opens Citadel quietly in the tray; needs administrator rights to change; unticking deletes the task) ·
**Program signatures: Warn about unsigned or disguised programs** · **Updates: Check for a new version of Citadel** (+ Check now) ·
Confirmations: on exit · on exit when timers are active · when clearing the log · when allowing an app.

### Filtering
Block outbound connections for all · Block inbound connections for all · Allow loopback connections for all · Allow IPv6 for all · Turn off system rules ·
After Citadel closes: **Permanent rules** / **Temporary rules**.

### Blocklist
Disable / Allow / Block for each built-in list.

### Notifications
Enable notifications · Enable notifications sound · Stay quiet when a full-screen app is in front · **Show Citadel when a new app is blocked while it is minimised or in the tray** · Time between similar notifications (0–604 800 s).

### Packets log
Write blocked packets to a log file · **Encrypt the log file** (on by default) · **Also list allowed connections** · Maximum log size (kB; the file is cleared when it reaches it) · log file location.

### Protection
| Option | Effect |
|---|---|
| Tamper protection | Every 15 s while Citadel runs, checks that all of its filters are still installed; puts them back if not. |
| Start-up protection | Boot-time filters block traffic while Windows starts, until Citadel's permanent filters load (this PC talking to itself still works). Windows itself switches them off once its filtering service has started, so Citadel does not need to be running for that. Meant for **Permanent rules**. Tried once on a test PC with permanent rules and a VPN: after a restart Windows and the VPN connected as usual. The block itself can't be seen from the window, so what was checked is that it does not get in the way. |
| Port-scan protection | No "port unreachable" replies and closed TCP ports dropped silently (Microsoft's recommended method). |
| Program signature checks | Windows checks each allowed program's digital signature on this PC. A ⚠ in the Apps list marks programs that are unsigned, have a broken signature, or are named like a core Windows file (svchost.exe …) but sit outside the Windows folder. **Check access** shows who signed it. Switch off in Settings → General. |
| Hosts-file protection | Remembers the hosts file; every 10 s checks for changes and asks **Restore the old file** or **Keep the change**, listing new lines. Citadel's own website-list updates are approved automatically (the check pauses while an update is being written). |
| Closing the window keeps Citadel in the tray | ✕ hides instead of quitting. |
| **Password lock** | Set / change / remove a password (6+ characters). While locked, everything can be viewed but nothing changed; menus, tabs, modes and notifications ask to unlock. Locks again when hidden to the tray or restarted. |

## 10. Tray icon

Left-click: open Citadel. Right-click: **Open Citadel** · Normal · Block everything · Allow all outgoing · Learning (current one ticked) ·
Enable/Disable filters (opens the window to confirm) · **Exit**. Tooltip shows filter state and mode.
While hidden, timers, learning, tamper and hosts checks, notifications and list updates keep running.

## 11. Security and privacy

- Profile encrypted with **Windows Data Protection** for your account on this PC (`profile.dat`); unreadable copies are set aside, never overwritten.
- Exports: **AES-256-GCM** with a key from your password (**PBKDF2-SHA256, 600 000 rounds**); wrong passwords and changed files are rejected.
- Lock password stored only as a salted PBKDF2 hash, checked in constant time.
- No telemetry. Network use by Citadel itself: downloading the threat lists and country lists you add (HTTPS, WinHTTP inside `citadel.exe`), checking GitHub for a new release (start-up and every few hours; Settings → General → Updates turns it off; nothing is installed by Citadel), resolving website names in your rules, and a reverse-DNS lookup of a blocked connection's address for the pop-up's **Name** line. Program signature checks and SHA-256 fingerprints are worked out locally; nothing is sent anywhere unless you click **VirusTotal** or **web search**, which open your browser.
- System changes are limited to Citadel's own filters, one marked hosts-file section (website lists), Windows Defender Firewall on/off when you ask in the update pop-up, QoS upload limits you set, and the scheduled task *Citadel* if you tick **Start Citadel when Windows starts**.

Details: [SECURITY.md](../SECURITY.md).

## 12. Command line

```
citadel.exe                    open Citadel
citadel.exe -install           turn filters on (administrator)
citadel.exe -install -temp     turn filters on until the next restart
citadel.exe -uninstall         undo everything Citadel changed (administrator)
citadel.exe -uninstall -purge  the same, and delete Citadel's settings, lists and logs
citadel.exe --tray             open hidden in the tray (used by Start with Windows)
```

If an uninstall ever leaves something behind, `tools/Citadel-Cleanup.ps1` (a stand-alone PowerShell script, run as
administrator) removes whatever is left; `-CheckOnly` only reports. See `tools/Citadel-Cleanup.md`.

## 13. Keyboard and mouse

| Input | Action |
|---|---|
| Ctrl + / Ctrl − / Ctrl 0 | Text size larger / smaller / reset |
| Delete | Delete selected apps (with confirmation) |
| Ctrl + click | Select several rows |
| Double-click | Toggle an app · edit a rule |
| Right-click anywhere on a row | Row menu |
| Enter | Confirm the unlock / import password |

## 14. Files and folders

| Path | Contents |
|---|---|
| `%APPDATA%\Citadel\profile.dat` | Encrypted profile (or `profile.json` if encryption is off). |
| `%APPDATA%\Citadel\citadel.log` | Optional packets log, encrypted line by line with Windows data protection (readable only by this Windows account on this PC; **Export log…** saves a readable CSV). With encryption off it is plain CSV (date, app, path, local address/port, remote address/port, protocol, filter, filter id, direction, state, IP version). Allowed connections are logged with state *Allowed*). |
| `%APPDATA%\Citadel\lists\` | Downloaded online blocklists. |
| `citadel.ini` next to `citadel.exe` | Portable mode: keep everything beside the program. |
| Task Scheduler → *Citadel* | Only if *Start Citadel when Windows starts* is ticked. |

A profile from the earlier "Bulwark" name is carried over automatically, and the old readable copy removed.

## 15. Defaults

| Setting | Default |
|---|---|
| Block outbound / inbound for all | On / On |
| Allow loopback / IPv6 | On / On |
| Telemetry blocklist · Update · Apps | Block · Disabled · Disabled |
| Rules | Permanent |
| Quick mode | Normal |
| Notifications · sound · quiet in full screen · timeout | On · On · On · 60 s |
| Packets log to file · size | Off · 1024 kB |
| Encrypt the log file · show allowed connections | On · Off |
| Encrypted profile · close to tray · tamper protection | On · On · On |
| Start-up · port-scan · hosts-file protection | Off · Off · Off |
| Text size · theme · language | 115 % · dark (new installs) · English |
| Tab hints (the round **i**) | Off |
| Program signature checks · update check | On · On |
| Show Citadel when a new app is blocked while minimised | On |
| Start Citadel when Windows starts | Off |

## 16. Requirements and limits

- Windows 10 or 11, 64-bit, Direct3D 12 graphics (any PC that runs Windows 10/11). Administrator rights to change filters.
- One program file, about 10 MB, no installer needed.
- Website-name rules use exact names; wildcards (`*.example.com`) aren't possible with Windows filters.
- Traffic per app counts TCP over IPv4; the overall graph counts everything.
- Upload limits use Windows QoS policies; downloads can't be limited.
- Timers and Learning only advance while Citadel runs (window or tray).
- Start-up protection, port-scan protection and upload limits need administrator rights when they are switched on.
