# Security and privacy

## What Citadel stores

| File (in `%APPDATA%\Citadel`) | Contents | Protection |
|---|---|---|
| `profile.dat` | Apps, rules, settings | Encrypted with Windows Data Protection (DPAPI) for your Windows account on this PC, plus an app-specific secret. Another account or PC can't read it. |
| `citadel.log` | Blocked packets, and allowed connections if you tick "Show allowed connections" (only if you turn on "Write to a file") | Each line encrypted with Windows Data Protection (DPAPI) for your Windows account on this PC (setting "Encrypt the log file", on by default); a line that can't be encrypted is skipped, never written as plain text. **Export log…** saves a readable CSV. With encryption off it is plain text CSV. Size-limited (default 1024 KB). Lines written before encryption was turned on stay plain until the log is cleared. |
| `lists\*.txt` | Downloaded threat lists (bad addresses and bad websites) | Plain text (public lists). |

If `profile.dat` can't be decrypted (for example after copying it to another PC), Citadel keeps it
aside as `profile.dat.unreadable-<time>` and never overwrites it.

## What Citadel changes on the system

| Where | When | Undo |
|---|---|---|
| Windows Filtering Platform | Enable filters, quick modes, protections | **Disable filters**, or uninstalling, removes every Citadel filter (own provider and sublayer). |
| Windows' hosts file | Only when you add a *Bad websites* list | Citadel writes one marked section (`# >>> Citadel website blocklist …`) and nothing else; removing the last list, or uninstalling, removes the section. Hosts-file protection treats Citadel's own changes as approved. |
| Windows Defender Firewall | Only when you click *Turn off Defender Firewall* in the update pop-up | The pop-up after the update offers *Turn Defender Firewall back on* (only if it was on before). Citadel keeps a small marker file (`defender-off.flag`) while it is the one that switched it off, so uninstalling can switch it back on. |
| QoS policies | Only when you set an upload limit | Set the limit back to *No limit*; uninstalling removes every policy named *Citadel limit …*. |
| Task Scheduler | Only when you tick *Start Citadel when Windows starts* (Settings → General) | Untick it, or uninstall; the task *Citadel* is deleted. The task runs `citadel.exe --tray` at your sign-in with full rights (so there is no prompt), no battery or run-time limit. |

**Uninstalling leaves nothing behind.** The installer's uninstaller runs `citadel.exe -uninstall -purge`
as administrator. It removes the filters, the hosts-file section, the *Citadel* scheduled task and the
upload-limit policies, switches Windows Defender Firewall back on if Citadel turned it off, and deletes
Citadel's settings, lists and logs (`%APPDATA%\Citadel`, for every Windows account on the PC that used it).
The installer then removes the program files, the shortcuts and its "run as administrator" registry value.
Run by hand, `citadel.exe -uninstall` does the same except for deleting your settings and logs.

## Exports

**File → Export profile…** protects the file with your password:
PBKDF2-SHA256 (600 000 rounds) derives a 256-bit key, and AES-256-GCM encrypts and
authenticates the data (Windows CNG). A wrong password or a changed file is rejected.
Readable `.json` exports are only made when you choose them.

## Password lock

The lock password is never stored — only a salted PBKDF2-SHA256 hash (600 000 rounds),
compared in constant time. While locked, Citadel can be viewed but not changed. The
command line (`-install`, `-uninstall`) is not covered by the lock, so an administrator can
always recover.

## Network access by Citadel itself

Citadel goes online only to download the threat lists and country lists you add (ipdeny.com for
countries), to look up website names you put in rules, to look up the name of a blocked connection's
address (reverse DNS, shown in the pop-up), and to ask `api.github.com` whether a newer release exists (start-up and every few
hours; Settings → General → Updates turns it off). All of it uses HTTPS through Windows' own
WinHTTP inside `citadel.exe`. The update check sends no information about you beyond what any web
request carries, and Citadel never downloads or runs an update itself: it opens the download page
and you run the installer. There is no telemetry and no account.

Program signature checks (Windows' own `WinVerifyTrust`) and the SHA-256 fingerprint used for
**Check on VirusTotal** are worked out on your PC. Nothing is sent to anyone unless you click
**Check on VirusTotal** or **What is this program?**: those open your browser, with only the fingerprint
(VirusTotal) or the file name (web search) in the address. Citadel never uploads a file.

## Filters

All filters are added under Citadel's own WFP provider and sublayer. Tamper protection re-checks
them every 15 seconds while Citadel runs. **Check access…** shows which filters Windows has
installed for any app.

## Reporting a problem

Describe the issue and the steps to reproduce it; please don't include your exported profile
or log, as they list the apps on your PC.
