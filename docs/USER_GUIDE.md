# Citadel user guide

Citadel decides which apps on your computer may use the network. This guide walks through
every part of the window.

- [1. First start](#1-first-start)
- [2. The main window](#2-the-main-window)
- [3. Quick modes](#3-quick-modes)
- [4. Allowing and blocking apps](#4-allowing-and-blocking-apps)
- [5. Timers](#5-timers)
- [6. Rules](#6-rules)
- [7. Blocklists](#7-blocklists)
- [8. Connections, traffic and the packets log](#8-connections-traffic-and-the-packets-log)
- [9. Notifications](#9-notifications)
- [10. Protection settings](#10-protection-settings)
- [11. The tray icon](#11-the-tray-icon)
- [12. Your data, export and import](#12-your-data-export-and-import)
- [13. Troubleshooting](#13-troubleshooting)

---

## 1. First start

1. Open **Citadel**. You can look around without special rights.
2. Click **Run as administrator** (top right). Windows asks for permission — changing filters,
   watching blocked packets and measuring traffic all need it.
3. Decide which apps may use the internet (see section 4). Two quick ways:
   - **Allow an open app…** — pick the window of an app you use.
   - **Learning** mode — for 30 minutes, every new app that connects is allowed and remembered. Apps you have already blocked stay blocked until you allow them.
4. Click **Enable filters** and confirm. From now on, apps that aren't allowed are blocked.
   The very first time, on a new profile, Citadel says so and learns for **5 minutes** first:
   open and connect your VPN and the apps you use, and they are allowed and remembered. Then it
   returns to Normal mode by itself. It never does this again unless you start Learning yourself.

> With **permanent rules** (the default) the filters stay active even after you close Citadel
> or restart Windows. **Disable filters** removes everything Citadel added.

## 2. The main window

| Area | What it shows |
|---|---|
| Header | Filter state (green = on), the quick-mode picker, **Enable/Disable filters**, and the round **i** button. Click the **i** to switch tab hints on or off: pressed in (filled) means a short explanation of the tab (what it shows and how to use it) appears when you point at it in the sidebar; out (outline only) means no hints. Hints are off until you switch them on, and the same switch is in **View → Show tab hints** and in Settings. **Help → Quick guide to the tabs** opens a balloon with the explanation for every tab at once; click anywhere else, or press Esc, to close it. |
| Sidebar | The tabs, as a list down the left side, in two groups. **Apps and rules**: Apps · Services · UWP apps · System rules · User rules. **Network**: Blocklist · Connections · Traffic · Packets log. The number beside each name is how many items it holds. |
| Search | Filters the list in the current tab. |
| App panel | On the Apps tab, click one app and a panel opens on the right with its details and buttons (section 4). |
| Status bar | Filter state, blocking mode, packet watch, and **Text size** (A- / A+). |

Text size: **A- / A+** in the status bar, **View → Text size**, or **Ctrl +**, **Ctrl −**, **Ctrl 0**.
Theme: **View → Theme** (follow Windows, light, dark).

## 3. Quick modes

Pick a mode in the header or from the tray icon.

| Mode | What happens |
|---|---|
| **Normal** | Your allowed apps and rules decide. |
| **Block everything** | Nothing may use the network (the PC talking to itself still works). |
| **Allow all outgoing** | Every app may connect out; blocklists and the inbound block still apply. |
| **Learning** | For 30 minutes, every new app that connects is allowed and remembered, then Citadel returns to Normal. Apps already listed as blocked stay blocked until you allow them. |

## 4. Allowing and blocking apps

The **Apps** tab has three buttons above the list: **All**, **Allowed** and **Blocked**, each with a count. Click one to show only those apps.

Click an app once and a **panel opens on the right**. It shows the app's icon and name, whether it is
**Allowed** or **Blocked**, and tags (timer, LAN only, any version). Under that:

- **Check access…**, **Block** / **Allow** and **Delete** (Delete is greyed out for entries Windows or Citadel needs).
- **Signature** — who signed the program, *Not signed*, or why the signature is invalid.
- **Location** and **Added** (for example *18 Dec 2026, 21:57*).
- **Speed limit** — the upload limit, or *No limit*.
- **Search the web for this app** and **Check on VirusTotal**.

The panel shows only while exactly one app is selected, so **Ctrl + click** a second app and it closes.
It also needs a window wide enough for it (Citadel's default size is); on a narrow window it stays hidden and the list gets the room.
The toolbar above the list wraps onto a second line when there isn't space.

The list groups programs:

- **Apps with internet access** (ticked)
- **Apps with timer** (yellow) — allowed for a limited time
- **Apps with your own rules (allowed)** and **(blocked)** — apps named in your own rules, split by whether they can reach the internet
- **Apps without internet access**

Tick or untick an app, or double-click it. Right-click for more:

| Menu item | Use |
|---|---|
| Allow / Block network access | Same as the tick box. |
| Timer | Allow for 5 min … 24 hr (see section 5). |
| Local network only | Allowed to this PC and your local network (printer, NAS), never the internet. |
| Create rule… | Make a rule for just this app. |
| Match any version (survives updates) | Turns version numbers in the path into `*`. Great for apps that move to a new folder on every update (e.g. Microsoft Store apps). |
| Edit path… | Write your own pattern: `*` = any text, `?` = one character. |
| Upload speed limit… | Slow down how fast the app can **send** data (Windows can't limit downloads). |
| 🔎 What is this program? | Opens a web search for the file name. |
| 🛡 Check on VirusTotal | Opens VirusTotal with the file's SHA-256 fingerprint (worked out on your PC; the file isn't uploaded). Also in the Connections, Packets log and Traffic right-click menus. |
| Disable notifications | Stop pop-ups for this app. |
| Open containing folder · Copy path · Delete | As named. Entries with a 🔒 are needed by Windows or Citadel. |

Tags next to the name: **any version · N matches**, **LAN only**, **↑ KB/s** (upload limit). The same tags appear in the panel.

**Sorting.** Click a column heading on any tab to sort: A–Z, click again for Z–A, a third time for the normal order. The ✔ heading puts allowed items first. On the Apps tab the order applies inside each group.

### Checking an "any version" entry

After **Match any version**, you can see that it works in three places:

1. **Apps tab** — the tag reads **any version · 1 match** (green). Hover the app's name to see the
   exact file it matches right now. Red **no match** means the pattern finds nothing.
2. **Edit path…** — the dialog lists the files the pattern matches as you type.
3. **Connections tab** — while the app is online, its **Access** column says
   **Allowed · any version**; and the **Packets log** stops showing it as blocked.

Store apps (such as Claude) live in a protected folder that can't be listed; Citadel finds their
current version from Windows' list of installed Store apps and from running programs, and
re-checks every minute, so after an update the filters follow by themselves.

**Services** and **UWP apps** tabs work the same way for Windows services and Store apps.

## 5. Timers

Right-click an app (in Apps, Connections or the Packets log) → **Timer** → choose
5 or 15 minutes, or 1, 4, 12 or 24 hours. The app moves to **Apps with timer**
and shows the time left. When it runs out the app is blocked again. **Disable timer** ends it early.
Timers only count down while Citadel is running (in the window or the tray).

## 6. Rules

**System rules** keep Windows working (DNS, DHCP, time sync…). You can turn them on or off and
add apps to them.

**User rules** are your own. **Add rule** and fill in:

| Field | Meaning |
|---|---|
| Action | Allow or Block. Block rules beat allow rules. |
| Direction | Outbound, Inbound or Both. |
| Protocol | Any, TCP, UDP, ICMP… |
| Remote / Local | `;`-separated: ports `443`, ranges `8000-8080`, addresses `1.2.3.4`, networks `10.0.0.0/8`, address ranges `a-b`, address with port `1.2.3.4:443`, IPv6 `[ff02::fb]:5353`, **website names** `example.com` or `example.com:443`. Empty = any. |
| Apps | Tick apps; none ticked = every app. |

Website names are looked up when filters are applied and re-checked every minute. Wildcard names
like `*.example.com` aren't supported (Windows filters work on addresses).

## 7. Blocklists

![The Blocklist tab: the three built-in lists, bad IP addresses and bad websites](images/blocklist.png)

Three built-in lists, each **Disable / Allow / Block**:
Microsoft spying and telemetry (blocked by default), Microsoft update, Microsoft applications.

### Block a whole country

In the **Bad IP addresses** card, open **🌍 Block a country**, pick a country and Citadel adds that country's address ranges as a list (refreshed daily). Every app is then blocked from reaching them. Remove it with ✕. This also blocks that country's websites and services, so use it with care.

### Known-bad addresses and websites (threat lists)

Citadel can keep itself up to date with free public threat lists:

1. **Bad IP addresses** — open **➕ Recommended lists** and pick one or more:
   Spamhaus DROP (criminal networks), abuse.ch Feodo Tracker (botnet servers),
   Emerging Threats compromised, FireHOL Level 1, CINS Army, IPsum level 3.
   They're blocked by Citadel's filters for every app while filters are enabled.
2. **Bad websites — scam, phishing, malware** — pick Phishing sites or Malware sites. Website
   names can't be blocked by Windows filters, so Citadel writes them into its own marked section
   of the hosts file (run as administrator). The tag shows how many sites are blocked. All website
   lists together may hold up to 30 000 names: Windows slows to a crawl when the hosts file is
   much bigger, so a list that would go over the limit is left out and says so.

When you click **Update now** or add a list, a pop-up offers to **Disable filters** (Citadel) and
**Turn off Defender Firewall** first, which helps big website lists download smoothly. If Citadel can't
switch the firewall itself, the Windows Defender Firewall page opens so you can. When the update is done, Citadel
offers buttons to switch both back on.

You can also paste the address of any other list. Lists update **daily** on their own; click
**Update now** to update at once, ✕ to remove a list (the hosts-file section is cleaned up too).
Private network ranges in a list are always skipped. Note: browsers set to use their own
secure DNS (DNS over HTTPS) may not use the hosts file.

## 8. Connections, traffic and the packets log

- **Connections** — every open connection with its app, addresses and state. Tick
  **Open ports only** to see ports waiting for incoming connections. Right-click to allow or block.
- **Traffic** — live download/upload graph for all adapters, with the running total beside each speed; per-app download, upload and totals
  (administrator, TCP IPv4). Right-click an app for an upload speed limit.
- **Packets log** — every blocked connection (administrator). Right-click → **Show in list**,
  **Timer**, **Create rule for this address**. Tick **Write to a file** to keep a log
  (`citadel.log`, cleared when it reaches the size limit in Settings). The file is encrypted so
  only your Windows account on this PC can read it; use **Export log…** to save a readable CSV.
  Tick **Show allowed connections** to also list open connections, tagged **Allowed**.

## 9. Notifications

When an app that isn't allowed tries to connect, a card appears at the bottom right:
**Allow**, **Block**, **Later**, **Allow for 30 minutes**, **Create rule…**, or
**Don't notify for this app**. The card also tells you what the program is: its description,
company and version, whether it is digitally signed, and the name of the address it tried to reach.
Click **🔎 What is this program? (web search)** or **🛡 Check on VirusTotal** to check it before you
decide. If Citadel is minimised or in the tray, the window comes forward (or the taskbar button
flashes). Settings → Notifications sets the sound, quiet mode for full-screen apps, whether the window
comes forward, and how often the same app may notify (default 60 s).

## 10. Protection settings

Settings has six pages (General, Filtering, Blocklist, Notifications, Packets log, Protection). Every
page scrolls. Changes take effect as you make them; **OK** keeps them and **Cancel** (or ✕) puts back what
you had when you opened the window. In **General** you can also pick the **language** (11 languages),
the theme (dark by default), turn on **Start Citadel when Windows starts**, and switch off program
signature checks or update checks.

![Settings, Filtering page](images/settings-filtering.png)

Settings → **Protection**:

![Settings, Protection page](images/settings-protection.png)

| Setting | What it does |
|---|---|
| Tamper protection | If something removes Citadel's filters, they're put back within 15 seconds. |
| Start-up protection | Blocks the network while Windows starts, until Citadel's filters load. Windows lifts it by itself once its filtering service is up. Meant for permanent rules. Tried once on a test PC with a VPN: after a restart everything connected as usual. |
| Port-scan protection | Closed ports stay silent, so scanners can't map your PC. |
| Hosts-file protection | Warns when the hosts file changes and can put the old one back. Citadel's own website-list updates don't trigger it. |
| Keep in tray on close | The window's ✕ hides Citadel in the tray. |
| Password lock | Changes need a password. Citadel locks again when hidden or restarted. Forgotten passwords can't be recovered. |

## 11. The tray icon

Click the Citadel shield in the notification area to open the window. Right-click for the quick
modes, Enable/Disable filters and **Exit**. **File → Exit** in the window also really quits.
With **Start Citadel when Windows starts** ticked (Settings → General), Citadel opens in the tray when you
sign in, with full rights and no prompt.

## 12. Your data, export and import

- Your profile (apps, rules, settings) is saved **encrypted** for your Windows account
  (`%APPDATA%\Citadel\profile.dat`). Settings → General can turn this off.
- **File → Export profile…** saves a copy protected by a password you choose (`.citadel`), or a
  readable `.json` if you prefer. **File → Import profile…** reads either.
- Portable mode: an empty `citadel.ini` next to `citadel.exe` keeps everything beside it.

## 13. Troubleshooting

| Problem | Try |
|---|---|
| An allowed app is still blocked | Right-click it → **Check access…**: it shows how the app is allowed, which Citadel filters Windows really has for it, and what blocked it recently — and re-applies the filters if they were out of date. If the app moved to a new folder after an update: **Match any version**. If nothing in Citadel blocks it, the cause is elsewhere (another firewall, VPN/proxy, the app's own settings). |
| No internet at all | Check the quick mode isn't **Block everything**; or **Disable filters**. If you can't reach Citadel, run `citadel.exe -uninstall` as administrator to remove its filters (it also undoes Citadel's other system changes). |
| A VPN (for example Proton VPN) won't start or connect once filters are on | Citadel blocks every app you haven't allowed, and that includes a VPN's programs and background service. Before switching filters on, connect the VPN with **Learning** mode running for a few minutes so its programs are allowed, or allow them in the Apps tab. When the pop-ups ask about the VPN after a restart, allow them. |
| "Administrator rights are needed" | Click **Run as administrator**. |
| Packets log / Traffic per app empty | They need administrator rights. |
| Forgot the lock password | Run `citadel.exe -uninstall` as administrator to remove the filters, then delete `%APPDATA%\Citadel\profile.dat` (this resets your apps and rules). |
| Remove Citadel completely | Uninstall it from Windows Settings → Apps. The uninstaller removes the filters, the hosts-file section, the start-up task and the upload limits, switches Windows Defender Firewall back on if Citadel turned it off, and deletes Citadel's settings, lists and logs (`%APPDATA%\Citadel`), so nothing is left behind. Without the installer, run `citadel.exe -uninstall -purge` as administrator, then delete the program. If anything is still left afterwards, see *Something of Citadel is left behind* below. |

### The hosts file is "busy" and Citadel can't change it

Windows' DNS Client keeps a very big hosts file open and re-reads it, and while it does a program
is refused with "being used by another process". Waiting does not help. This is what happens
after a huge website list (for example *Phishing Army* in Citadel 1.8.3 or earlier) has been
applied. To take Citadel's section out of the hosts file, open **PowerShell as administrator**
(the title bar starts with "Administrator:") and run:

```powershell
$p="$env:SystemRoot\System32\drivers\etc\hosts"
$keep=$true
$out = foreach ($l in [IO.File]::ReadAllLines($p)) {
  if ($l -like '# >>> Citadel website blocklist*') { $keep=$false; continue }
  if ($l -like '# <<< Citadel website blocklist*') { $keep=$true; continue }
  if ($keep) { $l }
}
"Keeping $($out.Count) lines"
for ($i=1; $i -le 300; $i++) {
  try { [IO.File]::WriteAllLines($p, $out); "Written on try $i"; break }
  catch {
    if ($i % 20 -eq 0) {
      $id=(Get-CimInstance Win32_Service -Filter "Name='Dnscache'").ProcessId
      "Still locked on try $i, restarting DNS Client (PID $id)"
      taskkill /F /PID $id | Out-Null
    }
    Start-Sleep -Milliseconds 100
  }
}
"Names left: " + @(Get-Content $p | Where-Object { $_ -like '0.0.0.0 *' }).Count
```

It rewrites the file without Citadel's section, restarting the DNS Client when the file stays
locked (Windows starts it again by itself within a second). Name lookups pause for a few seconds
while that happens. "Written on try N" means it worked; "Names left" shows how many Citadel
names remain. Afterwards start Citadel as administrator and add your website lists again.

### Something of Citadel is left behind

Uninstalling Citadel from Windows Settings (or running `citadel.exe -uninstall -purge`) undoes
everything it changed. If an uninstall was interrupted, if the program was deleted by hand, or if
the hosts file stays locked, use the clean-down script. Download
[Citadel-Cleanup.ps1](https://github.com/0x-stdout/Citadel-Network-Firewall/raw/main/tools/Citadel-Cleanup.ps1), open **PowerShell as administrator**, go to the folder you saved it
in and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Citadel-Cleanup.ps1 -CheckOnly
```

This only reports what is left and changes nothing. Run it again without `-CheckOnly` to remove it
(it asks you to type YES first). Its page, [Citadel-Cleanup.md](https://github.com/0x-stdout/Citadel-Network-Firewall/blob/main/tools/Citadel-Cleanup.md), lists every step, the switches
(`-KeepData`, `-Force`, `-FirewallOn`) and checks you can run by hand. The script is new. It has been tried on a test PC, but not yet on every kind of leftover (its page
says which), so take a restore point first.
