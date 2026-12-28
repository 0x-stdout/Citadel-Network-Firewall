<#
.SYNOPSIS
    Citadel clean-down: removes everything Citadel installed or changed on this PC.

.DESCRIPTION
    A "sledgehammer" for when the normal uninstall is not enough, or when Citadel is already gone
    and something of it is left behind. It does not need Citadel to be installed or working.

    In this order it removes:
      1. the running Citadel program
      2. Citadel's own uninstall, if citadel.exe is still in Program Files (best effort)
      3. Windows Filtering Platform: every Citadel filter, its sublayer and its provider
      4. the Citadel section of the hosts file (if Windows keeps the file locked, the script
         restarts the Windows DNS Client service until the write gets through)
      5. the "Citadel" start-up task
      6. upload-limit (QoS) policies named "Citadel limit ..."
      7. Windows Defender Firewall, switched back on if Citadel switched it off
      8. Citadel's settings, lists and logs, for every Windows account (unless -KeepData)
      9. the program folder, the shortcuts, the installer's registry entries, temporary files

    Run it in a PowerShell window opened AS ADMINISTRATOR (the title bar starts with
    "Administrator:"). Try -CheckOnly first: it only reports and changes nothing.

.PARAMETER CheckOnly
    Report what is left of Citadel. Change nothing.

.PARAMETER Force
    Do not ask for confirmation before cleaning.

.PARAMETER KeepData
    Leave Citadel's settings, lists and logs (%APPDATA%\Citadel) in place.

.PARAMETER FirewallOn
    Also switch Windows Defender Firewall on if it is off, even when Citadel left no marker that
    it was the one that switched it off.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Citadel-Cleanup.ps1 -CheckOnly

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Citadel-Cleanup.ps1
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Force,
    [switch]$KeepData,
    [switch]$FirewallOn
)

$ErrorActionPreference = 'Continue'

# Names and keys Citadel uses (they never change between versions).
$ProviderKey = '{6B2F4E1A-93C7-4D58-A1E2-B7D40C9F3A51}'
$SubLayerKey = '{6B2F4E1A-93C7-4D58-A1E2-B7D40C9F3A52}'
$TaskName    = 'Citadel'
$UninstallId = '{387126BC-B5DB-4F25-B614-C3DC2E37EFC0}_is1'
$HostsPath   = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$StartMark   = '# >>> Citadel website blocklist*'
$EndMark     = '# <<< Citadel website blocklist*'
$KnownData   = @('profile.json', 'profile.dat', 'citadel.log', 'bulwark.log', 'activity.txt', 'activity.old.txt', 'diagnostics.txt', 'defender-off.flag', 'lists')

$script:Found = 0
$script:Failed = New-Object System.Collections.Generic.List[string]
$script:FirewallWasTurnedOffByCitadel = $false

function Say([string]$Text, [string]$Color = 'Gray') { Write-Host $Text -ForegroundColor $Color }
function Head([string]$Text) { Write-Host ''; Write-Host $Text -ForegroundColor Cyan }
function Report-Clear([string]$Text) { Say "  [clear]  $Text" 'Green' }
function Report-Found([string]$Text) { $script:Found++; Say "  [FOUND]  $Text" 'Yellow' }
function Report-Fixed([string]$Text) { Say "  [fixed]  $Text" 'Green' }
function Report-Note([string]$Text) { Say "  [note]   $Text" 'DarkYellow' }
function Report-Failed([string]$Text) { $script:Failed.Add($Text); Say "  [FAILED] $Text" 'Red' }

# ------------------------------------------------------------------ helpers

function Get-UserProfileFolders {
    # The real profile folders under C:\Users. Junctions such as "All Users" and "Default User" lead to
    # folders that are visited anyway, so they are skipped (otherwise one file is reported several times).
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
}

function Get-CitadelDataFolders {
    # Citadel's data folder of every Windows account (also the old name, Bulwark), but only a folder
    # that really holds Citadel's files.
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($u in (Get-UserProfileFolders)) {
        foreach ($name in @('Citadel', 'Bulwark')) {
            $d = Join-Path $u.FullName "AppData\Roaming\$name"
            if (Test-Path -LiteralPath $d -PathType Container) {
                foreach ($k in $KnownData) {
                    if (Test-Path -LiteralPath (Join-Path $d $k)) { $list.Add($d); break }
                }
            }
        }
    }
    return $list
}

function Test-CitadelShortcut([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $target = $shell.CreateShortcut($Path).TargetPath
        return ($target -like '*\citadel.exe')
    } catch {
        return $false
    }
}

function Remove-Tree([string]$Path) {
    # Delete a folder or file, trying a few times in case something still has it open.
    for ($i = 1; $i -le 5; $i++) {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $Path)) { return $true }
        Start-Sleep -Milliseconds 600
    }
    return (-not (Test-Path -LiteralPath $Path))
}

$WfpCode = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class CitadelWfp
{
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, [MarshalAs(UnmanagedType.LPStruct)] Guid key);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, [MarshalAs(UnmanagedType.LPStruct)] Guid key);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, [MarshalAs(UnmanagedType.LPStruct)] Guid key);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, [MarshalAs(UnmanagedType.LPStruct)] Guid key, out IntPtr subLayer);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, [MarshalAs(UnmanagedType.LPStruct)] Guid key, out IntPtr provider);

    const uint FILTER_NOT_FOUND = 0x80320003;
    const uint PROVIDER_NOT_FOUND = 0x80320005;
    const uint SUBLAYER_NOT_FOUND = 0x80320007;

    static string Hex(uint rc) { return "0x" + rc.ToString("X8"); }

    static IntPtr Open()
    {
        IntPtr engine;
        uint rc = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine);
        if (rc != 0) throw new Exception("FwpmEngineOpen0 failed: " + Hex(rc));
        return engine;
    }

    static Guid ReadGuid(IntPtr p)
    {
        byte[] b = new byte[16];
        Marshal.Copy(p, b, 0, 16);
        return new Guid(b);
    }

    // Every filter whose provider is the given one. FWPM_FILTER0 starts with filterKey (16 bytes),
    // then displayData (2 pointers), flags (4 bytes), then the providerKey pointer.
    static List<Guid> CollectKeys(IntPtr engine, Guid provider)
    {
        List<Guid> keys = new List<Guid>();
        int ptr = IntPtr.Size;
        int off = 16 + 2 * ptr + 4;
        off = (off + ptr - 1) / ptr * ptr;
        IntPtr eh;
        uint rc = FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out eh);
        if (rc != 0) throw new Exception("FwpmFilterCreateEnumHandle0 failed: " + Hex(rc));
        try
        {
            while (true)
            {
                IntPtr entries;
                uint n;
                rc = FwpmFilterEnum0(engine, eh, 512, out entries, out n);
                if (rc != 0) throw new Exception("FwpmFilterEnum0 failed: " + Hex(rc));
                for (int i = 0; i < n; i++)
                {
                    IntPtr f = Marshal.ReadIntPtr(entries, i * ptr);
                    IntPtr pk = Marshal.ReadIntPtr(f, off);
                    if (pk == IntPtr.Zero) continue;
                    if (ReadGuid(pk) == provider) keys.Add(ReadGuid(f));
                }
                if (entries != IntPtr.Zero)
                {
                    IntPtr e = entries;
                    FwpmFreeMemory0(ref e);
                }
                if (n < 512) break;
            }
        }
        finally
        {
            FwpmFilterDestroyEnumHandle0(engine, eh);
        }
        return keys;
    }

    // { number of Citadel filters, 1 if the sublayer exists, 1 if the provider exists }
    public static int[] Inspect(string provider, string subLayer)
    {
        Guid pk = new Guid(provider);
        Guid sk = new Guid(subLayer);
        IntPtr engine = Open();
        try
        {
            int filters = CollectKeys(engine, pk).Count;
            IntPtr x;
            int hasSub = 0;
            int hasProv = 0;
            if (FwpmSubLayerGetByKey0(engine, sk, out x) == 0) { hasSub = 1; FwpmFreeMemory0(ref x); }
            if (FwpmProviderGetByKey0(engine, pk, out x) == 0) { hasProv = 1; FwpmFreeMemory0(ref x); }
            return new int[] { filters, hasSub, hasProv };
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    // Deletes the filters, then the sublayer and the provider, all in one transaction.
    // Returns how many filters were deleted; throws with a short reason when Windows refuses.
    public static int Remove(string provider, string subLayer)
    {
        Guid pk = new Guid(provider);
        Guid sk = new Guid(subLayer);
        IntPtr engine = Open();
        try
        {
            uint rc = FwpmTransactionBegin0(engine, 0);
            if (rc != 0) throw new Exception("FwpmTransactionBegin0 failed: " + Hex(rc));
            bool done = false;
            try
            {
                List<Guid> keys = CollectKeys(engine, pk);
                foreach (Guid k in keys)
                {
                    uint r = FwpmFilterDeleteByKey0(engine, k);
                    if (r != 0 && r != FILTER_NOT_FOUND) throw new Exception("deleting a filter failed: " + Hex(r));
                }
                uint s = FwpmSubLayerDeleteByKey0(engine, sk);
                if (s != 0 && s != SUBLAYER_NOT_FOUND) throw new Exception("deleting the sublayer failed: " + Hex(s));
                uint p = FwpmProviderDeleteByKey0(engine, pk);
                if (p != 0 && p != PROVIDER_NOT_FOUND) throw new Exception("deleting the provider failed: " + Hex(p));
                rc = FwpmTransactionCommit0(engine);
                if (rc != 0) throw new Exception("FwpmTransactionCommit0 failed: " + Hex(rc));
                done = true;
                return keys.Count;
            }
            finally
            {
                if (!done) FwpmTransactionAbort0(engine);
            }
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }
}
'@

# ------------------------------------------------------------------ steps

function Step-Process {
    Head '1. The Citadel program'
    $p = @(Get-Process -Name citadel -ErrorAction SilentlyContinue)
    if ($p.Count -eq 0) { Report-Clear 'Citadel is not running'; return }
    Report-Found "Citadel is running ($($p.Count) process)"
    if ($CheckOnly) { return }
    $p | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
    if (@(Get-Process -Name citadel -ErrorAction SilentlyContinue).Count -eq 0) {
        Report-Fixed 'stopped it (its filters stay in place until they are removed below)'
    } else {
        Report-Failed 'could not stop citadel.exe'
    }
}

function Step-OwnUninstall {
    Head '2. Citadel own uninstall'
    $candidates = @("$env:ProgramFiles\Citadel\citadel.exe")
    if (${env:ProgramFiles(x86)}) { $candidates += "${env:ProgramFiles(x86)}\Citadel\citadel.exe" }
    $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $exe) { Report-Clear 'citadel.exe is not in Program Files (the steps below do all the work)'; return }
    if ($CheckOnly) { Report-Found "citadel.exe is installed: $exe"; return }
    $flags = @('-uninstall')
    if (-not $KeepData) { $flags += '-purge' }
    try {
        $proc = Start-Process -FilePath $exe -ArgumentList $flags -WindowStyle Hidden -PassThru
        if (-not $proc.WaitForExit(120000)) {
            $proc | Stop-Process -Force -ErrorAction SilentlyContinue
            Report-Note 'citadel.exe did not finish within 2 minutes and was stopped; the steps below finish the job'
        } else {
            Report-Fixed ("ran citadel.exe " + ($flags -join ' ') + " (the steps below check it and finish the job)")
        }
    } catch {
        Report-Note "could not run it ($($_.Exception.Message)); carrying on without it"
    }
}

function Step-Wfp {
    Head '3. Windows Filtering Platform (Citadel filters)'
    try {
        if (-not ('CitadelWfp' -as [type])) { Add-Type -TypeDefinition $WfpCode }
    } catch {
        Report-Failed "could not load the Windows filtering helper: $($_.Exception.Message)"
        return
    }
    try {
        $info = [CitadelWfp]::Inspect($ProviderKey, $SubLayerKey)
    } catch {
        Report-Failed "could not read the Windows filters: $($_.Exception.Message)"
        return
    }
    if ($info[0] -eq 0 -and $info[1] -eq 0 -and $info[2] -eq 0) {
        Report-Clear 'no Citadel filters, sublayer or provider in Windows'
        return
    }
    $subText = 'no'; if ($info[1] -eq 1) { $subText = 'yes' }
    $provText = 'no'; if ($info[2] -eq 1) { $provText = 'yes' }
    Report-Found "$($info[0]) Citadel filter(s); sublayer present: $subText; provider present: $provText"
    if ($CheckOnly) { return }
    try {
        $removed = [CitadelWfp]::Remove($ProviderKey, $SubLayerKey)
        Report-Fixed "deleted $removed filter(s), the sublayer and the provider"
    } catch {
        Report-Failed "Windows refused: $($_.Exception.Message)"
        return
    }
    try {
        $again = [CitadelWfp]::Inspect($ProviderKey, $SubLayerKey)
        if ($again[0] -eq 0 -and $again[1] -eq 0 -and $again[2] -eq 0) {
            Report-Clear 'checked again: nothing of Citadel is left in Windows Filtering Platform'
        } else {
            Report-Failed "still there after deleting: $($again[0]) filter(s). Restart Windows and run this script again."
        }
    } catch {
        Report-Note "could not re-check ($($_.Exception.Message))"
    }
}

function Step-Hosts {
    Head '4. The hosts file'
    if (-not (Test-Path -LiteralPath $HostsPath)) { Report-Clear 'there is no hosts file'; return }
    $tmp = Join-Path (Split-Path -Parent $HostsPath) 'hosts.citadel-tmp'
    if (Test-Path -LiteralPath $tmp) {
        Report-Found 'leftover temporary file hosts.citadel-tmp'
        if (-not $CheckOnly) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $tmp)) { Report-Fixed 'removed hosts.citadel-tmp' } else { Report-Failed 'could not remove hosts.citadel-tmp' }
        }
    }
    try { $lines = [IO.File]::ReadAllLines($HostsPath) } catch { Report-Failed "could not read the hosts file: $($_.Exception.Message)"; return }

    # Walk the file, dropping every marked section (start marker to end marker). Every line outside
    # a section is kept as it is.
    $out = New-Object System.Collections.Generic.List[string]
    $skipping = $false
    $sections = 0
    $names = 0
    foreach ($line in $lines) {
        $t = $line.Trim()
        if (-not $skipping) {
            if ($t -like $StartMark) {
                $skipping = $true
                $sections++
            } else {
                $out.Add($line)
            }
        } else {
            if ($t -like $EndMark) { $skipping = $false }
            elseif ($t -like '0.0.0.0 *') { $names++ }
        }
    }
    if ($sections -eq 0) { Report-Clear "the hosts file has no Citadel section ($($lines.Count) lines, all yours)"; return }
    Report-Found "the hosts file has Citadel's section ($names website names)"
    if ($skipping) { Report-Failed 'a Citadel start marker has no end marker; the hosts file was left alone. Edit it by hand.'; return }
    if ($CheckOnly) { return }

    # Citadel keeps a blank line in front of its section and none at the end of the file.
    while ($out.Count -gt 0 -and $out[$out.Count - 1].Trim() -eq '') { $out.RemoveAt($out.Count - 1) }

    $item = Get-Item -LiteralPath $HostsPath -Force
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }

    # A very big hosts file stays open in the Windows DNS Client service, and Windows then refuses the
    # write ("being used by another process"). Retry quickly; every 20th failure restart the DNS Client
    # (it comes back by itself within a second) so that it lets go of the file.
    $written = $false
    $restarts = 0
    $sharedHost = $false
    for ($attempt = 1; $attempt -le 300; $attempt++) {
        try {
            [IO.File]::WriteAllLines($HostsPath, $out.ToArray())
            $written = $true
            break
        } catch {
            if ($attempt % 20 -eq 0 -and $restarts -lt 10 -and -not $sharedHost) {
                $svc = Get-CimInstance Win32_Service -Filter "Name='Dnscache'" -ErrorAction SilentlyContinue
                $id = 0
                if ($svc) { $id = [int]$svc.ProcessId }
                if ($id -gt 0) {
                    $others = @(Get-CimInstance Win32_Service -Filter "ProcessId=$id" -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'Dnscache' })
                    if ($others.Count -gt 0) {
                        $sharedHost = $true
                        Report-Note 'the DNS Client shares its process with other Windows services, so it is not restarted'
                    } else {
                        $restarts++
                        Report-Note "the hosts file is still locked; restarting the Windows DNS Client (process $id)"
                        & taskkill.exe /F /PID $id | Out-Null
                    }
                }
            }
            Start-Sleep -Milliseconds 100
        }
    }
    $dns = Get-Service -Name Dnscache -ErrorAction SilentlyContinue
    if ($dns -and $dns.Status -ne 'Running') { Start-Service -Name Dnscache -ErrorAction SilentlyContinue }
    if (-not $written) {
        Report-Failed 'Windows would not release the hosts file. Close anything that may hold it (antivirus, hosts editors), then run this script again.'
        return
    }
    Start-Process -FilePath ipconfig.exe -ArgumentList '/flushdns' -WindowStyle Hidden
    $check = [IO.File]::ReadAllLines($HostsPath)
    if (@($check | Where-Object { $_.Trim() -like $StartMark }).Count -eq 0) {
        Report-Fixed "removed Citadel's section ($names names); your other $($out.Count) lines are kept"
    } else {
        Report-Failed 'Citadel section is still in the hosts file after writing it'
    }
}

function Step-Task {
    Head '5. The start-up task'
    $t = @(Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
    if ($t.Count -eq 0) { Report-Clear 'there is no scheduled task called Citadel'; return }
    $runsCitadel = @($t[0].Actions | Where-Object { $_.Execute -like '*citadel*' }).Count -gt 0
    if (-not $runsCitadel) { Report-Note 'a task called Citadel exists but does not start citadel.exe, so it is left alone'; return }
    Report-Found 'scheduled task "Citadel" (starts Citadel with Windows)'
    if ($CheckOnly) { return }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (@(Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).Count -gt 0) {
        & schtasks.exe /Delete /TN $TaskName /F 2>&1 | Out-Null
    }
    if (@(Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).Count -eq 0) { Report-Fixed 'task removed' } else { Report-Failed 'could not remove the Citadel task' }
}

function Step-Qos {
    Head '6. Upload limits (QoS policies)'
    $pol = @()
    try { $pol = @(Get-NetQosPolicy -ErrorAction Stop | Where-Object { $_.Name -like 'Citadel limit*' }) } catch { Report-Note "could not read QoS policies ($($_.Exception.Message))"; return }
    if ($pol.Count -eq 0) { Report-Clear 'no upload-limit policies from Citadel'; return }
    Report-Found "$($pol.Count) upload-limit policy/policies named Citadel limit ..."
    if ($CheckOnly) { return }
    $pol | Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue
    $left = @(Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Citadel limit*' }).Count
    if ($left -eq 0) { Report-Fixed 'policies removed' } else { Report-Failed "$left policy/policies could not be removed" }
}

function Step-Firewall {
    Head '7. Windows Defender Firewall'
    $off = @()
    try { $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name }) } catch { Report-Note "could not read the firewall state ($($_.Exception.Message))"; return }
    if ($off.Count -eq 0) { Report-Clear 'Windows Defender Firewall is on for every network type'; return }
    $which = $off -join ', '
    if ($script:FirewallWasTurnedOffByCitadel) {
        Report-Found "Windows Defender Firewall is OFF for $which, and Citadel's marker says Citadel switched it off"
    } elseif ($FirewallOn) {
        Report-Found "Windows Defender Firewall is OFF for $which (-FirewallOn was given)"
    } else {
        Report-Note "Windows Defender Firewall is OFF for $which. Citadel left no marker, so this script does not touch it. Add -FirewallOn to switch it on."
        return
    }
    if ($CheckOnly) { return }
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction SilentlyContinue
    $still = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled }).Count
    if ($still -eq 0) { Report-Fixed 'Windows Defender Firewall is on again' } else { Report-Failed 'could not switch Windows Defender Firewall on' }
}

function Step-Data {
    Head '8. Settings, lists and logs'
    $folders = @(Get-CitadelDataFolders)
    if ($folders.Count -eq 0) { Report-Clear 'no Citadel data folder in any Windows account'; return }
    foreach ($d in $folders) {
        if ($KeepData) { Report-Note "$d (kept, because of -KeepData)"; continue }
        Report-Found $d
        if ($CheckOnly) { continue }
        if (Remove-Tree $d) { Report-Fixed 'deleted' } else { Report-Failed "could not delete $d" }
    }
}

function Step-Files {
    Head '9. Program folder, shortcuts, installer entries, temporary files'
    $dirs = @("$env:ProgramFiles\Citadel")
    if (${env:ProgramFiles(x86)}) { $dirs += "${env:ProgramFiles(x86)}\Citadel" }
    foreach ($dir in $dirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $ours = (Test-Path -LiteralPath "$dir\citadel.exe") -or (Test-Path -LiteralPath "$dir\unins000.exe")
        if (-not $ours) { Report-Note "$dir exists but holds no citadel.exe or unins000.exe, so it is left alone"; continue }
        Report-Found "program folder $dir"
        if ($CheckOnly) { continue }
        if (Remove-Tree $dir) { Report-Fixed 'deleted' } else { Report-Failed "could not delete $dir" }
    }

    $links = New-Object System.Collections.Generic.List[string]
    $links.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Citadel.lnk'))
    $links.Add((Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Citadel.lnk'))
    foreach ($u in (Get-UserProfileFolders)) {
        $links.Add((Join-Path $u.FullName 'Desktop\Citadel.lnk'))
        $links.Add((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Citadel.lnk'))
    }
    $seenLinks = @{}
    foreach ($lnk in $links) {
        $key = $lnk.ToLowerInvariant()
        if ($seenLinks.ContainsKey($key)) { continue }
        $seenLinks[$key] = $true
        if (Test-CitadelShortcut $lnk) {
            Report-Found "shortcut $lnk"
            if ($CheckOnly) { continue }
            Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $lnk)) { Report-Fixed 'deleted' } else { Report-Failed "could not delete $lnk" }
        }
    }

    foreach ($tmp in @((Join-Path $env:TEMP 'citadel-autostart.xml'))) {
        if (Test-Path -LiteralPath $tmp) {
            Report-Found "temporary file $tmp"
            if (-not $CheckOnly) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        }
    }

    foreach ($root in @('HKLM:', 'HKCU:')) {
        $layers = "$root\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
        if (Test-Path -LiteralPath $layers) {
            $props = Get-ItemProperty -LiteralPath $layers
            $names = @((Get-Item -LiteralPath $layers).Property | Where-Object { $_ -like '*\citadel.exe' -and ([string]$props.PSObject.Properties[$_].Value) -like '*RUNASADMIN*' })
            foreach ($n in $names) {
                Report-Found "registry: always run $n as administrator ($root)"
                if ($CheckOnly) { continue }
                Remove-ItemProperty -LiteralPath $layers -Name $n -ErrorAction SilentlyContinue
                $stillThere = @((Get-Item -LiteralPath $layers).Property | Where-Object { $_ -eq $n }).Count
                if ($stillThere -eq 0) { Report-Fixed 'registry value removed' } else { Report-Failed "could not remove registry value $n" }
            }
        }
        foreach ($sub in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
            $key = "$root\$sub\$UninstallId"
            if (Test-Path -LiteralPath $key) {
                Report-Found "registry: installer entry $key"
                if ($CheckOnly) { continue }
                Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
                if (-not (Test-Path -LiteralPath $key)) { Report-Fixed 'registry key removed' } else { Report-Failed "could not remove registry key $key" }
            }
        }
    }
}

# ------------------------------------------------------------------ main

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Say 'This is a 32-bit PowerShell window. Open the normal 64-bit Windows PowerShell (Admin) instead.' 'Red'
    exit 1
}
if (-not $isAdmin) {
    Say 'This script must run in a PowerShell window opened as Administrator.' 'Red'
    Say 'Right-click Start, choose Terminal (Admin) or Windows PowerShell (Admin), and run it again.' 'Red'
    Say 'The title bar of the right window starts with "Administrator:".' 'Red'
    exit 1
}

Say ''
if ($CheckOnly) {
    Say 'Citadel clean-down - CHECK ONLY (nothing will be changed)' 'White'
} else {
    Say 'Citadel clean-down' 'White'
}

if (-not $CheckOnly -and -not $Force) {
    Say ''
    Say 'This will stop Citadel and remove EVERYTHING it installed or changed on this PC:' 'Yellow'
    Say '  its Windows filters, its hosts-file section, its start-up task, its upload limits,' 'Yellow'
    Say '  its program folder and shortcuts, and (unless -KeepData) its settings, lists and logs.' 'Yellow'
    Say 'If Windows keeps the hosts file locked, the Windows DNS Client service is restarted:' 'Yellow'
    Say 'name lookups pause for a few seconds. Network protection from Citadel ends.' 'Yellow'
    $answer = Read-Host 'Type YES to continue'
    if ($answer -cne 'YES') { Say 'Nothing was changed.' 'Gray'; exit 0 }
}

# Remember, before anything is deleted, whether Citadel's marker says it switched the firewall off.
foreach ($d in @(Get-CitadelDataFolders)) {
    if (Test-Path -LiteralPath (Join-Path $d 'defender-off.flag')) { $script:FirewallWasTurnedOffByCitadel = $true }
}

Step-Process
Step-OwnUninstall
Step-Wfp
Step-Hosts
Step-Task
Step-Qos
Step-Firewall
Step-Data
Step-Files

Head 'Result'
if ($CheckOnly) {
    if ($script:Found -eq 0 -and $script:Failed.Count -eq 0) {
        Say 'Nothing of Citadel was found on this PC.' 'Green'
        exit 0
    }
    Say "$($script:Found) item(s) of Citadel found. Run the script again without -CheckOnly to remove them." 'Yellow'
    exit 1
}
if ($script:Failed.Count -eq 0) {
    Say 'Done. Nothing of Citadel is left. Run the script with -CheckOnly to double-check.' 'Green'
    exit 0
}
Say 'These could not be removed:' 'Red'
foreach ($f in $script:Failed) { Say "  - $f" 'Red' }
Say 'Restart Windows and run the script again. If something is still listed, open an issue on GitHub and paste that line.' 'Red'
exit 1
