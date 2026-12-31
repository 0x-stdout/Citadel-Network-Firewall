# Changelog

## 1.8.9 — December 2026

- Learning mode no longer lets blocked apps out. Learning used to allow every app that connected, including the ones listed under *Apps without internet access*, so an app you had left blocked was let out and remembered as allowed. Now Learning only adds apps that are not in the list yet. An app that is already there keeps its state, and while Learning runs Citadel holds each blocked app with a filter of its own (named *Blocked apps (Learning)* in the Packets log), so it is blocked just as in Normal mode and a rule that names it still applies. To release one, allow it yourself (*Allow selected*, or the Allow button in the app panel).
- The on-screen texts still say that apps which connect during Learning are allowed and remembered; they mean new apps. They are left as they are so the translations keep working.
- What has been tried: on a test PC (December 2026), with apps left under *Apps without internet access*, a Learning run kept them blocked (the *Blocked* count did not change), still learned new apps (Beyond Compare and another were added and allowed), and the Packets log showed the blocked attempts of one held app (wordcraft.exe) with the filter *Blocked apps (Learning)*. New tests cover the learning step and the filters built in Learning mode. Not yet seen: a blocked Windows service or Store app being held through a Learning run.

## 1.8.8 — December 2026

- The tab explanations (the hover hints switched on by the round **i**, and *Help → Quick guide to the tabs*) are now translated into all ten other languages. In 1.8.7 they stayed in English. The group headings above the sidebar tabs (*Apps and rules*, *Network*) and the *All / Allowed / Blocked* buttons over the Apps list are translated too. The translations are AI-assisted and have not been reviewed by a native speaker yet; please report mistakes on GitHub.
- A few buttons still show their English names in every language (for example *Edit…*, *Export log…* and *Block a country*), so an explanation may word such a button a little differently from the button itself.
- What has been tried: the language files were checked for matching entries, and the project owner approved the result before release. A clip of 1.8.7 in Polish showed the hint in English, which this fixes. Not yet seen: the new texts on screen, whether the longest ones (German, Russian) fit the hover balloon at other text sizes, and the capitalised headings in every language.

## 1.8.7 — December 2026

- New tab hints. A round **i** button sits in the header, just left of the *apps allowed* count. It is a switch: pressed in (filled) shows a short explanation of a tab (what it shows, how to use it, what the right-click menu offers) when you point at it in the sidebar; out (outline only) shows none. Hints are off until you switch them on. The same switch is in *View → Show tab hints* and in Settings, and it is remembered. *Help → Quick guide to the tabs* opens a balloon with the same explanation for every tab (grouped like the sidebar, with a link to the full user guide); click anywhere else, or press Esc, to close it. The button hides itself when the window is too narrow for it. The explanations themselves are in English for now and will be translated once the wording is settled; the buttons and menu entries around them are translated in all 11 languages (AI-assisted, not yet reviewed by a native speaker).
- Docs: the sidebar groups were described wrongly. *Blocklist* is under **Network**, not under *Apps and rules*; the User Guide, the feature list and the two HTML pages now say so.
- What has been tried: on a test PC at 115% text size (December 2026), the *i* switch and the hover balloons were seen working and looked right. Not yet seen: other text sizes, a narrow window, the *Help → Quick guide to the tabs* balloon, and the setting being kept after a restart.

## 1.8.6 — December 2026

- Clean-down tool (`tools/Citadel-Cleanup.ps1`): a report no longer lists the same shortcut more than once. Windows reaches the Public Desktop folder under more than one name (the *All Users* link), so one shortcut could be counted up to three times, and the total looked too high. Each item is now reported once.
- Clean-down tool, what has been tried: on a test PC with Citadel installed, a `-CheckOnly` report, a full clean-down and a second report that found nothing; and an install, use (a website list, *Start Citadel when Windows starts* and an upload limit switched on) and uninstall from Windows that also left nothing behind. Not yet tried on a real leftover: the script removing a stray filter, hosts-file section, start-up task or upload limit when Citadel's own uninstaller is not there. Take a restore point or VM checkpoint before a real run.
- The program itself is unchanged apart from its version number.

## 1.8.5 — December 2026

- Uninstall now also deletes `hosts.citadel-tmp`, the temporary file Citadel writes beside the hosts file. It is normally gone again within a moment, but it could be left behind if Citadel was stopped part way through a write.
- New clean-down tool for the rare case where an uninstall leaves something behind, or Citadel is already gone: `tools/Citadel-Cleanup.ps1`, with its page `tools/Citadel-Cleanup.md`. It reports what is left (`-CheckOnly`) and removes the filters, the hosts-file section, the start-up task, the upload limits, Citadel's data folders, the shortcuts and the installer's registry entries. If Windows keeps the hosts file locked, it restarts the DNS Client service until the write gets through. It is new and has not yet been confirmed on a clean machine, so run it with `-CheckOnly` first.
- Docs: the guide page's *Remove Citadel* row still described the old uninstall; it now matches the uninstaller. The troubleshooting tables gained the busy hosts file and the clean-down tool.

## 1.8.4 — December 2026

- Website lists can no longer freeze the internet. Windows' DNS Client service re-reads the whole hosts file whenever it or the network changes, and the very large *Phishing Army* list (about 147 000 names, several megabytes) kept name lookups stalled for minutes, so browsers slowed down and then lost the internet. *Phishing Army* is no longer offered. All website lists together may now hold at most 30 000 names: lists are taken smallest first, each one whole or not at all, and a list that doesn't fit is left out with a note on its row (*Not used: … too many for the hosts file*). This also covers lists you paste in yourself, and an existing profile that already holds *Phishing Army* has it left out, and when Citadel starts with administrator rights it rewrites an oversized hosts-file section without it.
- Removing a website list now always reaches the hosts file. If an update was still running, the removal was dropped and the old names stayed; it is now done as soon as the update ends. Without administrator rights, Citadel says the names stay until you run it as administrator, then takes them out.
- A busy hosts file ("being used by another process" while Windows is still reading it) no longer fails the update at once: Citadel retries for about half a minute, and if it still can't write, says the file is busy instead of telling you to run as administrator. A hosts file that Windows will not let go of (for example one made huge by *Phishing Army* on 1.8.3 or earlier) can be cleaned with the repair steps now in the User Guide's Troubleshooting section.
- Citadel no longer waits for Windows to finish flushing the DNS cache after writing the hosts file, which could hold an update open for minutes.
- First start after install: the very first time you click *Enable filters* on a new profile, Citadel explains that it will learn for 5 minutes first. Every app that connects in that time (your VPN, browser and so on) is allowed and remembered, and then Citadel returns to Normal mode by itself. It happens once, only on a brand-new profile, never for an existing one.

## 1.8.3 — December 2026

- Clean uninstall: uninstalling now leaves nothing behind. `citadel.exe -uninstall` undoes every change Citadel makes to a PC: the filters, the marked section in the hosts file, the *Citadel* start-with-Windows task and the upload-limit policies, and it switches Windows Defender Firewall back on when Citadel was the one that turned it off (a small `defender-off.flag` marker records that). With `-purge` it also deletes Citadel's settings, lists and logs for every Windows account that used it. The installer's uninstaller runs `-uninstall -purge`, and also removes the program folder. Earlier versions only removed the filters, so a start-up task, hosts-file section or upload limits could stay behind. To clean up a PC that had an older version, run the new `citadel.exe -uninstall -purge` once as administrator before uninstalling.

## 1.8.1 — December 2026

- Packet watch: a flood of blocked connections (thousands a second, for example right after start-up when many programs retry at once) could keep the processor busy. Citadel now looks up the drive letters once instead of 26 times per blocked packet, and handles at most 500 blocked-connection events a second. Extra events are skipped, and a note says so. The log still shows which apps and addresses are involved.
- Troubleshooting (User guide and the guide page): what to do when a VPN such as Proton VPN won't start once filters are on, and how to remove the filters if you are locked out.

## 1.8.0 — December 2026

- New layout: the tabs are now a list down the left side, in two groups (Apps and rules, Network), each with its count.
- Apps tab: All / Allowed / Blocked filter buttons above the list, and a panel on the right for the selected app. It shows the app's icon, its state, who signed it, its path, when it was added, its upload limit, the web search and VirusTotal checks, and Block/Allow, Check access and Delete buttons.
- New look: a deeper blue palette, the Inter font (built in; licence in THIRD_PARTY_NOTICES.md), rounded tick boxes, a new shield-and-padlock icon (program icon, tray, header, About window, pop-up and the logo in the docs), a curved marker on the selected tab, a red Disable filters button, and a little more room in tables and buttons.
- Dates in the Apps tab read like "18 Dec 2026, 21:57".
- The Apps table fits the window (the Path column takes the space that is left), the toolbar wraps on a narrow window, and the window opens larger (1400 x 800).
- The app panel puts Check access, Block/Allow and Delete at the top; the details below it scroll on a short window.
- Every check box and radio button in the program now uses the new rounded style (Settings, the rule editor, the Protection page, the toolbars). Clicking the label toggles a check box too.
- On a narrow window the header and status bar shorten instead of overlapping, the Apps table uses tighter columns, and the app panel hides until the window is wide enough for it. The smallest window is now 1000 pixels wide.
- Traffic tab: the Download and Upload arrows are now drawn as matching shapes (the Download arrow was small and covered the first letter), and the running total downloaded and uploaded is shown beside each speed.
- Settings: each page keeps its own scroll position (a page could open scrolled down with its first row hidden), and the explanatory notes keep their indent on every wrapped line.

## 1.7.1 — December 2026

- The project moved to a new GitHub address (github.com/0x-stdout/Citadel-Network-Firewall). The update check, the About-window links, the installer and the README now use it. Old links keep forwarding.

## 1.7.0 — December 2026

- Right-click any program on the Apps, Connections, Packets log or Traffic tab for "🔎 What is this program? (web search)" and "🛡 Check on VirusTotal", the same checks as in the blocked-connection pop-up. VirusTotal uses only the file's SHA-256 fingerprint, worked out on this PC; the file itself is never uploaded.

## 1.6.2 — December 2026

- Help → About Citadel: a "More information" row of links to the project pages on GitHub (Features, How it works, Architecture, Security, Comparison, Licence, Third-party notices, Source code).

## 1.6.1 — December 2026

- Settings window: every page now scrolls, so nothing is cut off at large text sizes; the explanatory notes wrap inside the window instead of running off the edge.
- Settings window: new **OK** and **Cancel** buttons. OK keeps your changes; Cancel (or the ✕) puts back the settings from when the window opened. Changes still take effect as you make them, so you can see them. (The "Start with Windows" task is changed straight away and is not undone by Cancel.)

## 1.6.0 — December 2026

- Every table can be sorted: click a heading (Apps, Services, UWP apps, System rules, User rules, Blocklist, Connections, Traffic; the Packets log already could). First click A–Z (or smallest first), second Z–A, third back to the normal order. The ✔ column heading sorts allowed apps first. On the Apps tab the groups stay in place and the order applies inside each group.
- New Settings → General → Startup: "Start Citadel when Windows starts". It creates a scheduled task that runs at sign-in with full rights (no prompt) and opens Citadel quietly in the tray (`--tray`). A blocked new app still brings the window forward.

## 1.5.5 — December 2026

- Apps tab: the "Apps with user rules" group is now split into "Apps with your own rules (allowed)" and "Apps with your own rules (blocked)", so the heading says whether those apps can reach the internet.

## 1.5.4 — December 2026

- Fixed a false "The hosts file was changed" alert that could appear right after Citadel itself updated the bad-website lists. The hosts-file watch now waits until Citadel's own update has finished and been approved.

## 1.5.3 — December 2026

- The rule window keeps its Confirm (new rule) / Save (edit) and Cancel buttons in view: the form scrolls instead of pushing them off a small screen or large text size.
- When a new app is blocked while Citadel is minimised or in the tray, the window now comes forward (and the taskbar button flashes) so you can decide, instead of only playing a sound. Turn it off in Settings → Notifications.

## 1.5.2 — December 2026

- Packets log: click a column heading (Date, App, Direction, Remote, Local, Protocol, Filter) to sort A–Z, again for Z–A, a third time to go back to newest first.
- Lower CPU use on busy PCs: bursts of blocked-packet events now share one screen refresh (at most about 7 a second), and the same app hitting the same address again within two seconds is logged as one row.
- The blocked pop-up recognises Microsoft Defender and other Microsoft components in ProgramData.

## 1.5.1 — December 2026

- The blocked pop-up has a "🛡 Check on VirusTotal" link. Citadel works out the program's SHA-256 fingerprint on this PC and opens that page in your browser; the file itself is never uploaded.

## 1.5.0 — December 2026

- The "connection was blocked" pop-up now says what the program is: its description, company and version from the file itself, the kind of program (Windows component, Store app, installed program…), the digital-signature result, and the name of the remote address. A "What is this program?" link opens a web search for the file name.

## 1.4.1 — December 2026

- The country picker no longer runs off the edge of the window, and "1 address" is no longer "1 addresses".

## 1.4.0 — December 2026

- Block whole countries: Settings → Blocklists → Bad IP addresses → "🌍 Block a country". Each country adds a list of its IPv4 address ranges (from ipdeny.com), downloaded and refreshed daily like the other lists, and blocked for all apps while filters are enabled. Remove a country with ✕.
- Private and local network ranges are still never blocked.

## 1.3.3 — December 2026

- The Enable/Disable filters button is translated.

## 1.3.2 — December 2026

- Translated more of the window: the status bar, the Filters enabled/disabled pill, the quick-mode names, the app group headings, the Search boxes and the Administrator tag.
- Texts that include a changing value (for example the learning countdown) are still shown in English.

## 1.3.1 — December 2026

### Changed
- **Dark theme is now the default** for new installs. Existing settings are kept; change it any time in Settings → General → Theme.
- Shorter German column and tab names ("Restzeit", "Paketlog") so they fit.

## 1.3.0 — December 2026

### Added
- **Languages.** Settings → General → Language: Español, Français, Deutsch, Português (Brasil), Italiano, Türkçe, Nederlands, Polski, Bahasa Indonesia and Русский. The menus, tabs, buttons, column headings and Settings are translated; longer messages that aren't translated yet stay in English. The texts live in plain files (`assets/lang/<code>.txt`, one `English<TAB>translation` per line), so corrections and new languages are easy to contribute. The translations were written with AI assistance and haven't had a native-speaker review yet — please report mistakes on GitHub.

## 1.2.1 — December 2026

### Fixed
- Citadel no longer shows the unsigned-program ⚠ for its own program file.

## 1.2.0 — December 2026

### Added
- **Digital-signature checks.** Windows checks each allowed program's signature on your PC (inside the file or through a Windows catalog; nothing is sent anywhere). A ⚠ appears in the Apps list next to programs that are unsigned, have a broken signature, or are named like a core Windows file (svchost.exe, lsass.exe and similar) but sit outside the Windows folder or aren't signed by Microsoft. **Check access** shows who signed the program. Turn it off in Settings → General → Program signatures.

## 1.1.7 — December 2026

### Added
- **Update popup.** When a new version is found, a window appears once for that version with **Download**, **What's new** and **Later**. The bar under the menu stays until dismissed. **Check now** always shows the window when a newer version exists.

## 1.1.6 — December 2026

### Changed
- **Starts as administrator.** The installed Citadel (Start menu, desktop shortcut and the "Start Citadel" option after install) now always asks Windows for administrator rights, so the packet log, traffic and filter changes work without clicking "Run as administrator" each time.

## 1.1.5 — December 2026

### Fixed
- **Installer** no longer stops with "unable to close all applications" when Citadel is running (it hides in the tray). The installer now stops Citadel itself before upgrading or uninstalling. Citadel's filters stay active while it is stopped.

## 1.1.4 — December 2026

### Fixed
- **Update check / list downloads timing out** on some PCs: downloads now ask for TLS 1.2/1.3 explicitly and, if the first try times out, try once more without proxy auto-detection. Error messages say which step failed.

## 1.1.3 — December 2026

### Fixed
- **Traffic tab:** in a short window the app table ran off the bottom edge and the last apps could not be reached. The graph now shrinks to make room and the table scrolls.

## 1.1.2 — December 2026

### Added
- **Windows installer.** Releases are now a single `Citadel-Setup.exe` (Start menu entry, optional desktop shortcut, uninstaller). Installing a newer one upgrades in place. Uninstalling removes Citadel's filters so the PC is not left blocked. The zip download is gone.
- **Update check.** Citadel asks GitHub for the newest release at start-up and every few hours, and shows a bar with **Download**, **What's new** and **Later** when a newer version exists. Turn it off in Settings → General → Updates, or press **Check now**. Nothing is downloaded or installed by Citadel itself.
- **About links.** The About box links to the project on GitHub, the user guide, what's new, all releases and the issue tracker.

### Changed
- The About box now says timers run from 5 minutes to 24 hours and mentions the update check.
- Removed leftover internal notes from source comments.

## 1.1.1 — December 2026

### Changed
- **Built-in data replaced with independently sourced data.** The blocklist addresses now come from the MIT-licensed WindowsSpyBlocker project (1,505 addresses; its lists date from May 2022). The system rules (26) and ready-made rules (9) were rewritten from IETF RFCs and Microsoft's port documentation, with new names. The DNS rule now covers TCP as well as UDP; NetBIOS, KMS, file-sharing and management rules start off.
- **Timer choices** are now 5 min, 15 min, 1 hr, 4 hr, 12 hr and 24 hr.
- The notices and documentation say where the data comes from. The program is GPL-3.0.

## 1.1.0 — December 2026

### Added
- **Allowed connections in the Packets log.** A new "Show allowed connections" switch (Packets log toolbar and Settings → Packets log) also lists connections that are open (so allowed), tagged **Allowed**, read from the live connection table; this PC talking to itself is left out. It shows connections as they are seen, about every 3 seconds, so very short ones can be missed. Off by default. Right-click an allowed row to block that app.
- **Encrypted log file.** The log file is now encrypted with Windows data protection by default (Settings → Packets log); **Export log…** saves a readable copy. Plain-text logging stays available by turning the option off.

### Fixed
- Learning mode now also allows apps that use only UDP (for example QUIC), and checks for new connections every second.
- Upload speed limits now match the program's full path, so another program with the same file name is no longer slowed down.
  Limits are removed again when the app is deleted or purged from the list.

## 1.0.0 — December 2026

First release of **Citadel** (developed as "Bulwark" until the rename).

### Firewall
- Filters through the Windows Filtering Platform under Citadel's own provider; permanent or until-restart rules.
- Allow-list protection: block outbound and inbound for all, allow loopback and local network, IPv6 on/off.
- Quick modes: Normal, Block everything, Allow all outgoing, Learning (30 min).
- System rules (DNS, DHCP, NTP, …), user rules with addresses, networks, ranges, ports, protocols and website names.
- Built-in blocklists (telemetry, updates, apps).
- Apps, Windows services and Microsoft Store apps; path patterns that survive app updates (also inside the
  protected WindowsApps folder, found through Windows' installed-package list and running programs); local-network-only apps.
- Timers from 2 minutes to 20 hours.

### Threat lists
- One-click recommended lists of bad IP addresses: Spamhaus DROP, abuse.ch Feodo Tracker, Emerging Threats
  compromised, FireHOL Level 1, CINS Army, IPsum level 3 (private ranges always skipped).
- Scam / phishing / malware website lists (malware-filter, Phishing Army) blocked through a managed hosts-file section.
- Automatic daily updates and "Update now"; lists download inside Citadel (WinHTTP), so its own filters never block them.
- "Before updating" pop-up with buttons to pause Citadel's filters and Windows Defender Firewall, and a reminder to switch both back on.

### Seeing what happens
- Live connections with open-ports filter, traffic graph and per-app traffic, packets log with app icons and log file.
- Packets log labels Windows' own traffic ("Windows (no app)", "System (Windows)") and can hide other firewalls' blocks.
- **Check access…**: why an app can or can't connect, including the filters Windows really has installed; re-applies
  out-of-date filters. Failed filter updates stay visible in the status bar with a retry.
- Blocked-connection notifications with Allow / Block / Later / 30 minutes / Create rule.
- Upload speed limits per app (Windows QoS).

### Protection
- Password lock, tamper protection, start-up (boot-time) protection, port-scan protection, hosts-file watch.
- Encrypted profile (Windows Data Protection); password-protected exports (AES-256-GCM).

### Documentation
- README, user guide and complete feature reference, each also as a web page; security notes; third-party notices; developer architecture.

### Interface
- Tray icon with quick modes; close-to-tray.
- Light and dark themes in the Citadel colours, adjustable text size, "Allow an open app" picker, About page.
- Scrolling Blocklist tab; single ~8 MB program file (Direct3D 12 renderer, size-optimised build).
