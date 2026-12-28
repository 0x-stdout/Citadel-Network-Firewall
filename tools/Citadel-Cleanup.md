# Citadel clean-down

Two ways to check that Citadel has left nothing behind, and one script that removes whatever is left.

Files:

- `Citadel-Cleanup.ps1` - the clean-down script ("sledgehammer").
- `Citadel-Cleanup.md` - this page.

**Status:** new in Citadel 1.8.5; the shortcut report was tidied in 1.8.6. It was written from Citadel's own code and has been tried on a test PC (December 2026). With Citadel installed, a `-CheckOnly` report listed everything and a full clean-down ended with "Nothing of Citadel is left". With `citadel.exe` removed from Program Files, so that Citadel's own uninstaller could not run first, the script on its own deleted 44 filters with the sublayer and the provider, a hosts-file section of 14 340 names (keeping the other lines), an upload-limit policy, the data folder, the program folder, the Start Menu shortcut and the installer's registry entries, and a second `-CheckOnly` found nothing. After an install, use and uninstall from Windows, `-CheckOnly` also found nothing. Not yet seen working: removal of the start-up task (none was present in that test). Run it with `-CheckOnly` first, and take a restore point or a VM checkpoint before the real run (see "Try it safely" below).

In most cases you don't need it: uninstalling Citadel from Windows Settings, or running `citadel.exe -uninstall -purge`, already undoes everything. Use the script when the uninstall was interrupted, when Citadel is already gone and something of it is left, or when the hosts file is stuck.

---

## 1. What Citadel changes on a PC

| What | Where | Removed by |
|---|---|---|
| Windows Filtering Platform filters, sublayer and provider | inside Windows (provider key `6B2F4E1A-93C7-4D58-A1E2-B7D40C9F3A51`, sublayer key `...3A52`) | script step 3 |
| Website blocklist | a marked section in `C:\Windows\System32\drivers\etc\hosts`, between `# >>> Citadel website blocklist ...` and `# <<< Citadel website blocklist <<<` | step 4 |
| Leftover temporary file | `C:\Windows\System32\drivers\etc\hosts.citadel-tmp` | step 4 |
| Start-with-Windows task | Task Scheduler task named `Citadel` | step 5 |
| Upload limits | QoS policies named `Citadel limit ...` | step 6 |
| Windows Defender Firewall switched off by Citadel | marker file `defender-off.flag` in Citadel's data folder | step 7 |
| Settings, lists, logs | `%APPDATA%\Citadel` of each account (old name: `%APPDATA%\Bulwark`) | step 8 |
| Program, shortcuts, installer entries | `C:\Program Files\Citadel`, Start Menu and Public Desktop shortcuts, two registry entries from the installer | step 9 |

Citadel itself writes nothing else to the registry.

---

## 2. Check by hand (read-only)

Open **Windows PowerShell as Administrator** (the title bar starts with `Administrator:`) and paste each block. Every block should print what the "Clear means" line says.

**Program is not running**

```powershell
Get-Process -Name citadel -ErrorAction SilentlyContinue
```

Clear means: no output.

**Windows filters**

```powershell
$f = "$env:SystemRoot\Temp\wfp-check.xml"
netsh wfp show filters file=$f | Out-Null
(Select-String -Path $f -Pattern '6b2f4e1a-93c7-4d58-a1e2-b7d40c9f3a5' -SimpleMatch).Count
Remove-Item $f
```

Clear means: `0`.

**Hosts file**

```powershell
$h = "$env:SystemRoot\System32\drivers\etc\hosts"
(Select-String -Path $h -Pattern 'Citadel website blocklist' -SimpleMatch).Count
(Get-Item $h).Length
Test-Path "$h.citadel-tmp"
```

Clear means: `0`, a small size (a stock hosts file is about 1 KB; a few KB if you have your own lines), and `False`.

**Start-up task, upload limits, firewall**

```powershell
Get-ScheduledTask -TaskName Citadel -ErrorAction SilentlyContinue
Get-NetQosPolicy | Where-Object { $_.Name -like 'Citadel limit*' }
Get-NetFirewallProfile | Select-Object Name, Enabled
```

Clear means: nothing from the first two, and `Enabled` is `True` for Domain, Private and Public (unless you keep Windows Firewall off on purpose).

**Files and shortcuts**

```powershell
Test-Path "$env:ProgramFiles\Citadel"
Test-Path "$env:APPDATA\Citadel"
Test-Path "$env:APPDATA\Bulwark"
Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Citadel.lnk"
Test-Path "$env:PUBLIC\Desktop\Citadel.lnk"
```

Clear means: `False` five times. (Run the `%APPDATA%` lines as each account that used Citadel; the script looks in every account.)

**Registry entries from the installer**

```powershell
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{387126BC-B5DB-4F25-B614-C3DC2E37EFC0}_is1'
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers').PSObject.Properties |
    Where-Object { $_.Name -like '*\citadel.exe' }
```

Clear means: `False`, and no output from the second command.

---

## 3. The script

### Run it

1. Right-click Start and choose **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Go to the folder that holds the script, for example `cd C:\Tools`.
3. Report only (changes nothing):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Citadel-Cleanup.ps1 -CheckOnly
   ```

4. Clean down (asks you to type `YES` first):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Citadel-Cleanup.ps1
   ```

5. Run the report again. It should end with "Nothing of Citadel was found on this PC."

### Switches

| Switch | Effect |
|---|---|
| `-CheckOnly` | Report what is left. Change nothing. |
| `-Force` | Do not ask for confirmation. |
| `-KeepData` | Keep Citadel's settings, lists and logs (`%APPDATA%\Citadel`). |
| `-FirewallOn` | Also switch Windows Defender Firewall on if it is off, even when Citadel left no marker that it switched it off. |

Exit code: `0` = clean, `1` = something was found (with `-CheckOnly`) or could not be removed.

### What it does, in order

1. Stops `citadel.exe`.
2. If `citadel.exe` is still in Program Files, runs its own `-uninstall -purge` (with a 2 minute limit).
3. Asks Windows for every filter that belongs to Citadel's provider and deletes them, then the sublayer and the provider, in one transaction. It checks again afterwards.
4. Removes Citadel's section from the hosts file and keeps every other line. If Windows refuses the write ("being used by another process"), it retries every 0.1 s and, on every 20th failure, restarts the Windows DNS Client service, which comes back by itself within a second. This is what cleared a 4.7 MB hosts file that Windows refused to release. It will not restart the DNS Client if that service shares a process with other Windows services.
5. Deletes the `Citadel` start-up task.
6. Deletes `Citadel limit ...` QoS policies.
7. Switches Windows Defender Firewall back on if Citadel's marker says Citadel switched it off (or with `-FirewallOn`).
8. Deletes Citadel's data folder for every Windows account (only folders that really hold Citadel's files).
9. Deletes the program folder, the Start Menu and Public Desktop shortcuts, the installer's uninstall entry, the "run as administrator" compatibility entry for `citadel.exe`, and the temporary `citadel-autostart.xml`.

It prints one line per finding: `[clear]`, `[FOUND]`, `[fixed]`, `[note]` or `[FAILED]`.

### What it leaves alone

- Your own lines in the hosts file.
- Windows Firewall rules (Citadel never changed them).
- Any program folder that holds neither `citadel.exe` nor `unins000.exe`, and any task called `Citadel` that does not start `citadel.exe`.
- Other programs' filters, tasks and policies.

### Things to know

- While Citadel's filters are removed, Citadel's blocking stops at once. Network access returns to what Windows Firewall alone allows.
- Name lookups pause for a moment if the DNS Client has to be restarted.
- A very large hosts file (from Citadel 1.8.3 and the Phishing Army list) is what causes the "busy" lock. The User Guide, under Troubleshooting, has the same repair as a stand-alone PowerShell block.
- If a line ends `[FAILED]`, restart Windows and run the script again. If it still fails, open an issue on GitHub and paste that line.

### Try it safely

1. On a test machine or VM, take a checkpoint (or a restore point) first.
2. Run with `-CheckOnly` while Citadel is installed. It should list what it finds and change nothing.
3. Run it for real, then run `-CheckOnly` again. Expect "Nothing of Citadel was found on this PC."
4. Run the hand checks in section 2 as a second opinion.
