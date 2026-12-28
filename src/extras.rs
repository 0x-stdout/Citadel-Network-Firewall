// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Extra Windows helpers: traffic counters, open windows, hosts file,
//! downloading online blocklists and upload speed limits.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sys;

// ---------------------------------------------------------------- traffic

/// Bytes received and sent by all network adapters (loopback left out).
pub fn total_bytes() -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    unsafe {
        let mut t: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut t) != 0 || t.is_null() {
            return (0, 0);
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        let (mut rx, mut tx) = (0u64, 0u64);
        for r in rows {
            // 24 = software loopback; 1 = up. Skip filter/virtual sub-interfaces that repeat the same counters.
            let flags: u8 = std::mem::transmute_copy(&r.InterfaceAndOperStatusFlags);
            let hardware = flags & 0x01 != 0;
            if r.Type != 24 && r.OperStatus == 1 && hardware {
                rx += r.InOctets;
                tx += r.OutOctets;
            }
        }
        FreeMibTable(t as *const c_void);
        (rx, tx)
    }
}

/// Bytes each process has moved over its current TCP (IPv4) connections, keyed by process id.
/// Counting starts the first time a connection is seen (needs administrator rights).
pub fn tcp_bytes_by_pid(seen: &mut HashMap<(u32, u32, u32, u32), (u64, u64)>) -> HashMap<u32, (u64, u64)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    let mut out: HashMap<u32, (u64, u64)> = HashMap::new();
    let mut live = std::collections::HashSet::new();
    unsafe {
        let mut size = 0u32;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        let mut buf = vec![0u8; size as usize + 8192];
        size = buf.len() as u32;
        if GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, 2, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != 0 {
            return out;
        }
        let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
        for r in rows {
            let key = (r.dwLocalAddr, r.dwLocalPort, r.dwRemoteAddr, r.dwRemotePort);
            live.insert(key);
            let mut row: MIB_TCPROW_LH = std::mem::zeroed();
            row.Anonymous.dwState = r.dwState;
            row.dwLocalAddr = r.dwLocalAddr;
            row.dwLocalPort = r.dwLocalPort;
            row.dwRemoteAddr = r.dwRemoteAddr;
            row.dwRemotePort = r.dwRemotePort;
            if !seen.contains_key(&key) {
                let rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: true };
                SetPerTcpConnectionEStats(
                    &row,
                    TcpConnectionEstatsData,
                    &rw as *const _ as *const u8,
                    0,
                    std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                    0,
                );
            }
            let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();
            let ok = GetPerTcpConnectionEStats(
                &row,
                TcpConnectionEstatsData,
                std::ptr::null_mut(),
                0,
                0,
                std::ptr::null_mut(),
                0,
                0,
                &mut rod as *mut _ as *mut u8,
                0,
                std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
            ) == 0;
            let now = if ok { (rod.DataBytesIn, rod.DataBytesOut) } else { (0, 0) };
            seen.insert(key, now);
            let e = out.entry(r.dwOwningPid).or_default();
            e.0 += now.0;
            e.1 += now.1;
        }
    }
    seen.retain(|k, _| live.contains(k));
    out
}

// ---------------------------------------------------------------- open windows

#[derive(Clone, Debug)]
pub struct OpenWindow {
    pub title: String,
    pub path: String,
}

unsafe extern "system" fn enum_cb(hwnd: windows_sys::Win32::Foundation::HWND, lparam: isize) -> i32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible};
    let list = &mut *(lparam as *mut Vec<(String, u32)>);
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let mut buf = [0u16; 256];
    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), 256);
    if n <= 0 {
        return 1;
    }
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    list.push((String::from_utf16_lossy(&buf[..n as usize]), pid));
    1
}

/// Visible windows with a title, and the program each belongs to (one entry per program).
pub fn open_windows() -> Vec<OpenWindow> {
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;
    let mut raw: Vec<(String, u32)> = vec![];
    unsafe {
        EnumWindows(Some(enum_cb), &mut raw as *mut _ as isize);
    }
    let me = std::process::id();
    let mut out: Vec<OpenWindow> = vec![];
    for (title, pid) in raw {
        if pid == me || title.trim().is_empty() {
            continue;
        }
        let Some(path) = sys::process_path(pid) else { continue };
        if path.to_lowercase().ends_with("\\explorer.exe") && title == "Program Manager" {
            continue;
        }
        if !out.iter().any(|w| w.path.eq_ignore_ascii_case(&path)) {
            out.push(OpenWindow { title, path });
        }
    }
    out.sort_by_key(|w| w.title.to_lowercase());
    out
}

// ---------------------------------------------------------------- hosts file

pub fn hosts_path() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join("drivers").join("etc").join("hosts")
}

pub fn read_hosts() -> Option<String> {
    std::fs::read(hosts_path()).ok().map(|b| String::from_utf8_lossy(&b).to_string())
}

/// A fingerprint of the text (FNV-1a), enough to notice any change.
pub fn fingerprint(text: &str) -> String {
    let mut h: u64 = 1469598103934665603;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    format!("{h:016x}-{}", text.len())
}

/// Writes the hosts file without ever leaving it half-written: the new text goes to a temporary
/// file beside it, is flushed to disk, and then replaces the hosts file in one step. If that
/// swap is refused (for example by security software), it falls back to writing in place.
pub fn write_hosts_file(text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let path = hosts_path();
    let tmp = hosts_temp_path();
    let staged = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if staged.is_ok() && std::fs::rename(&tmp, &path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&path, text)
}

pub fn restore_hosts(text: &str) -> std::io::Result<()> {
    write_hosts_file(text)
}

/// The temporary file `write_hosts_file` stages the new text in, beside the hosts file.
fn hosts_temp_path() -> PathBuf {
    hosts_path().with_file_name("hosts.citadel-tmp")
}

/// Deletes a file when it exists. A file that is not there is not an error.
fn remove_file_if_exists(p: &Path) -> Result<(), String> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Deletes the temporary file a hosts-file write leaves behind when Citadel is stopped part way
/// through it. Does nothing when there is none.
pub fn remove_hosts_temp() -> Result<(), String> {
    remove_file_if_exists(&hosts_temp_path())
}

// ---------------------------------------------------------------- online blocklists

/// Downloads a text file with Windows' own HTTP stack (WinHTTP), inside Citadel itself —
/// Citadel is always allowed, so its own filters never block its list updates.
pub(crate) fn download_text(url: &str) -> Result<String, String> {
    // First with Windows' automatic proxy settings; if that times out, once more connecting
    // directly (proxy auto-detection can stall on some networks).
    match fetch(url, false) {
        Err(e) if e.contains("timed out") => fetch(url, true).map_err(|e2| format!("{e2} (retried without a proxy)")),
        r => r,
    }
}

fn fetch(url: &str, direct: bool) -> Result<String, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("the address must start with https://".into());
    }
    let w_url = sys::wide(url);
    unsafe {
        let mut uc: URL_COMPONENTS = std::mem::zeroed();
        uc.dwStructSize = std::mem::size_of::<URL_COMPONENTS>() as u32;
        uc.dwHostNameLength = u32::MAX;
        uc.dwUrlPathLength = u32::MAX;
        uc.dwExtraInfoLength = u32::MAX;
        if WinHttpCrackUrl(w_url.as_ptr(), 0, 0, &mut uc) == 0 {
            return Err("that address isn't valid".into());
        }
        let host = String::from_utf16_lossy(std::slice::from_raw_parts(uc.lpszHostName, uc.dwHostNameLength as usize));
        let mut path = String::from_utf16_lossy(std::slice::from_raw_parts(uc.lpszUrlPath, uc.dwUrlPathLength as usize));
        if uc.dwExtraInfoLength > 0 {
            path.push_str(&String::from_utf16_lossy(std::slice::from_raw_parts(uc.lpszExtraInfo, uc.dwExtraInfoLength as usize)));
        }
        let secure = url.starts_with("https://");

        let agent = sys::wide("Citadel firewall list updater");
        let access = if direct { WINHTTP_ACCESS_TYPE_NO_PROXY } else { WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY };
        let session = WinHttpOpen(agent.as_ptr(), access, std::ptr::null(), std::ptr::null(), 0);
        if session.is_null() {
            return Err("Windows couldn't start a download".into());
        }
        // 30 s to resolve/connect/send; up to 5 minutes between pieces of a big list.
        WinHttpSetTimeouts(session, 30_000, 30_000, 30_000, 300_000);
        // Ask for TLS 1.2 / 1.3 (what sites like GitHub require); ignored where Windows can't.
        let protocols: u32 = 0x0800 | 0x2000;
        WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols as *const u32 as *const c_void, 4);
        let close = |h: *mut c_void| {
            if !h.is_null() {
                WinHttpCloseHandle(h);
            }
        };
        let w_host = sys::wide(&host);
        let conn = WinHttpConnect(session, w_host.as_ptr(), uc.nPort, 0);
        if conn.is_null() {
            close(session);
            return Err(format!("couldn't connect to {host}"));
        }
        let verb = sys::wide("GET");
        let w_path = sys::wide(&path);
        let req = WinHttpOpenRequest(
            conn,
            verb.as_ptr(),
            w_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            if secure { WINHTTP_FLAG_SECURE } else { 0 },
        );
        let fail = |msg: String| -> Result<String, String> {
            close(req);
            close(conn);
            close(session);
            Err(msg)
        };
        if req.is_null() {
            return fail("couldn't start the request".into());
        }
        if WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0
        {
            let code = windows_sys::Win32::Foundation::GetLastError();
            return fail(match code {
                12002 => "the download timed out while sending the request".into(),
                12007 => format!("{host} could not be found (no internet, or name lookups are blocked)"),
                12029 | 12030 => format!("couldn't connect to {host} (blocked or offline, error {code})"),
                12175 | 12045 | 12044 => "the site's security certificate was rejected (an antivirus may be inspecting traffic)".into(),
                c => format!("download failed (WinHTTP error {c})"),
            });
        }
        let mut status = 0u32;
        let mut len = 4u32;
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status as *mut u32 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
        );
        if status != 200 {
            return fail(format!("the server answered {status}"));
        }
        let mut body: Vec<u8> = vec![];
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut got = 0u32;
            if WinHttpReadData(req, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut got) == 0 {
                let code = windows_sys::Win32::Foundation::GetLastError();
                return fail(if code == 12002 { "the download timed out".into() } else { format!("download interrupted (error {code})") });
            }
            if got == 0 {
                break;
            }
            body.extend_from_slice(&buf[..got as usize]);
            if body.len() > 60_000_000 {
                return fail("the list is too large (over 60 MB)".into());
            }
        }
        close(req);
        close(conn);
        close(session);
        Ok(String::from_utf8_lossy(&body).to_string())
    }
}

// ---------------------------------------------------------------- Start with Windows

const AUTOSTART_TASK: &str = "Citadel";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The Task Scheduler definition that starts Citadel (in the tray) when this user signs in,
/// with full rights and no battery or run-time limits.
pub fn autostart_xml(user: &str, exe: &str) -> String {
    let user = xml_escape(user);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
<RegistrationInfo><Description>Starts the Citadel firewall when you sign in.</Description></RegistrationInfo>\n\
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>\n\
<Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n\
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\n\
<Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>--tray</Arguments></Exec></Actions>\n\
</Task>\n",
        xml_escape(exe)
    )
}

/// Is Citadel set to start when Windows starts?
pub fn autostart_on() -> bool {
    Command::new("schtasks")
        .args(["/Query", "/TN", AUTOSTART_TASK])
        .creation_flags_no_window()
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Turns "Start Citadel when Windows starts" on or off (a scheduled task that runs with full
/// rights, so there is no prompt at sign-in). Needs administrator rights.
pub fn set_autostart(on: bool) -> Result<(), String> {
    if !on {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", AUTOSTART_TASK, "/F"])
            .creation_flags_no_window()
            .output()
            .map_err(|e| e.to_string())?;
        return if out.status.success() || !autostart_on() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) };
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let name = std::env::var("USERNAME").map_err(|_| "can't tell which Windows user this is".to_string())?;
    let user = if domain.is_empty() { name } else { format!("{domain}\\{name}") };
    let xml = autostart_xml(&user, &exe.display().to_string());
    // Task Scheduler wants UTF-16 with a byte-order mark.
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let file = std::env::temp_dir().join("citadel-autostart.xml");
    std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
    let out = Command::new("schtasks")
        .args(["/Create", "/TN", AUTOSTART_TASK, "/XML"])
        .arg(&file)
        .arg("/F")
        .creation_flags_no_window()
        .output();
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

// ---------------------------------------------------------------- Microsoft Defender

/// Opens Windows Security at "Firewall & network protection".
pub fn open_firewall_settings() {
    crate::sys::open_file("windowsdefender://network");
}

/// Is Windows Defender Firewall on for any network profile?
pub fn defender_firewall_on() -> Option<bool> {
    let out = Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles", "state"])
        .creation_flags_no_window()
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_uppercase();
    if !out.status.success() || !text.contains("STATE") {
        return None;
    }
    Some(text.lines().any(|l| l.trim_start().starts_with("STATE") && l.trim_end().ends_with("ON")))
}

/// Turns Windows Defender Firewall off or on for all network profiles (the switch in Control
/// Panel → Windows Defender Firewall → "Turn Windows Defender Firewall on or off"). Needs
/// administrator rights; when that fails, the Control Panel page opens so the person can do it.
pub fn set_defender_firewall(off: bool) -> Result<(), String> {
    let ok = Command::new("netsh")
        .args(["advfirewall", "set", "allprofiles", "state", if off { "off" } else { "on" }])
        .creation_flags_no_window()
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok && defender_firewall_on() == Some(!off) {
        // Remember that Citadel did this, so uninstalling can switch it back on.
        let flag = defender_flag();
        if off {
            if let Some(dir) = flag.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&flag, "Citadel turned Windows Defender Firewall off.\r\n");
        } else {
            let _ = std::fs::remove_file(&flag);
        }
        Ok(())
    } else {
        open_firewall_panel();
        Err("Windows didn't allow it from here (run Citadel as administrator) — the Windows Defender Firewall \
             page is open: use \"Turn Windows Defender Firewall on or off\"."
            .into())
    }
}

/// A marker kept while Citadel is the one that switched Defender Firewall off.
fn defender_flag() -> PathBuf {
    crate::model::data_dir().join("defender-off.flag")
}

/// Turns Windows Defender Firewall back on when the marker says Citadel switched it off (used by
/// the uninstall). Returns whether it did. Without administrator rights this fails and keeps the marker.
pub fn restore_defender_if_ours(flag: &std::path::Path) -> Result<bool, String> {
    if !flag.exists() {
        return Ok(false);
    }
    let ok = Command::new("netsh")
        .args(["advfirewall", "set", "allprofiles", "state", "on"])
        .creation_flags_no_window()
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok && defender_firewall_on() == Some(true) {
        let _ = std::fs::remove_file(flag);
        Ok(true)
    } else {
        Err("couldn't turn Windows Defender Firewall back on".into())
    }
}

/// Opens Control Panel → Windows Defender Firewall → "Turn Windows Defender Firewall on or off".
pub fn open_firewall_panel() {
    let ok = Command::new("control.exe")
        .args(["/name", "Microsoft.WindowsFirewall", "/page", "pageConfigureSettings"])
        .spawn()
        .is_ok();
    if !ok {
        crate::sys::open_file("firewall.cpl");
    }
}

fn save_list(url: &str, text: &str) -> Result<(), String> {
    let path = crate::model::online_list_path(url);
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::write(&path, text).map_err(|e| e.to_string())
}

/// Downloads a list of bad addresses and saves it beside the profile.
pub fn download_list(url: &str) -> Result<usize, String> {
    let text = download_text(url)?;
    let n = crate::model::parse_online_list(&text).len();
    if n == 0 {
        return Err("no addresses found in that list (only IP addresses and networks are supported)".into());
    }
    save_list(url, &text)?;
    Ok(n)
}

/// Downloads a list of bad website names and saves it beside the profile.
pub fn download_domains(url: &str) -> Result<usize, String> {
    let text = download_text(url)?;
    let n = crate::model::parse_domain_list(&text).len();
    if n == 0 {
        return Err("no website names found in that list".into());
    }
    save_list(url, &text)?;
    Ok(n)
}

const HOSTS_START: &str = "# >>> Citadel website blocklist (managed by Citadel - do not edit inside) >>>";
const HOSTS_END: &str = "# <<< Citadel website blocklist <<<";

/// The hosts file without Citadel's section.
fn hosts_without_section(text: &str) -> String {
    let mut out = vec![];
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == HOSTS_START {
            inside = true;
            continue;
        }
        if line.trim() == HOSTS_END {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    let mut s = out.join("\r\n");
    while s.ends_with("\r\n\r\n") {
        s.truncate(s.len() - 2);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cargo test winhttp_download -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn winhttp_download_large_list() {
        let t = std::time::Instant::now();
        let text = download_text("https://phishing.army/download/phishing_army_blocklist.txt").unwrap();
        let n = crate::model::parse_domain_list(&text).len();
        println!("{} bytes, {n} sites in {:.1}s", text.len(), t.elapsed().as_secs_f32());
        assert!(n > 100_000);
        let small = download_text("https://www.spamhaus.org/drop/drop.txt").unwrap();
        assert!(crate::model::parse_online_list(&small).len() > 100);
        assert!(download_text("https://www.spamhaus.org/no-such-file-xyz.txt").is_err());
    }

    #[test]
    fn autostart_task_text() {
        let x = autostart_xml("PC\\Mu&k", "C:\\Program Files\\Citadel\\citadel.exe");
        assert!(x.contains("<UserId>PC\\Mu&amp;k</UserId>"));
        assert!(x.contains("<Command>C:\\Program Files\\Citadel\\citadel.exe</Command>"));
        assert!(x.contains("<Arguments>--tray</Arguments>"));
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    }

    #[test]
    fn defender_is_left_alone_without_the_marker() {
        // No marker file: nothing is switched, and no command is run.
        assert_eq!(restore_defender_if_ours(std::path::Path::new("Z:\\no\\such\\folder\\defender-off.flag")), Ok(false));
    }

    #[test]
    fn a_leftover_temp_file_is_deleted_and_a_missing_one_is_fine() {
        let dir = std::env::temp_dir().join(format!("citadel-test-{}-hosts-temp", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("hosts.citadel-tmp");
        std::fs::write(&f, "0.0.0.0 bad.com\r\n").unwrap();
        assert_eq!(remove_file_if_exists(&f), Ok(()));
        assert!(!f.exists(), "the leftover file is gone");
        assert_eq!(remove_file_if_exists(&f), Ok(()), "a file that is not there is not an error");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_section_is_replaced_and_removed() {
        let original = "# Copyright (c) Microsoft\r\n127.0.0.1 my.dev\r\n";
        let with = format!("{original}\r\n{HOSTS_START}\r\n0.0.0.0 bad.com\r\n{HOSTS_END}\r\n");
        let cleaned = hosts_without_section(&with);
        assert!(cleaned.contains("127.0.0.1 my.dev"));
        assert!(!cleaned.contains("bad.com"));
        assert!(!cleaned.contains("Citadel"));
    }
}

/// How many names Citadel's section in the hosts file blocks now.
pub fn hosts_section_count() -> usize {
    let Some(text) = read_hosts() else { return 0 };
    let mut inside = false;
    let mut n = 0;
    for line in text.lines() {
        match line.trim() {
            l if l == HOSTS_START => inside = true,
            l if l == HOSTS_END => inside = false,
            l if inside && l.starts_with("0.0.0.0 ") => n += 1,
            _ => {}
        }
    }
    n
}

/// Removes Citadel's website-blocklist section from the hosts file, when there is one. Returns
/// whether the file was changed.
pub fn remove_hosts_section() -> Result<bool, String> {
    match read_hosts() {
        Some(t) if t.contains(HOSTS_START) => write_hosts_section(&[]).map(|_| true),
        _ => Ok(false),
    }
}

/// Writes Citadel's website blocklist into the hosts file (each name sent to 0.0.0.0, i.e.
/// nowhere), replacing its earlier section; an empty list removes the section. Needs
/// administrator rights. Returns the new hosts text so hosts-file protection can approve it.
pub fn write_hosts_section(domains: &[String]) -> Result<String, String> {
    let old = read_hosts().unwrap_or_default();
    let mut text = hosts_without_section(&old);
    if !domains.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
        text.push_str(HOSTS_START);
        text.push_str("\r\n");
        for d in domains {
            text.push_str("0.0.0.0 ");
            text.push_str(d);
            text.push_str("\r\n");
        }
        text.push_str(HOSTS_END);
        text.push_str("\r\n");
    } else if !text.ends_with('\n') {
        text.push_str("\r\n");
    }
    // While Windows' DNS Client is still reading a big hosts file it keeps the file open, and a
    // write is refused with "being used by another process". Wait a little and try again.
    let mut result = write_hosts_file(&text);
    for wait in [2u64, 4, 8, 15] {
        match &result {
            Err(e) if hosts_file_busy(e) => {
                std::thread::sleep(std::time::Duration::from_secs(wait));
                result = write_hosts_file(&text);
            }
            _ => break,
        }
    }
    result.map_err(|e| {
        if hosts_file_busy(&e) {
            "the hosts file is busy: Windows is still reading it. Try again in a minute or two. If it stays busy, see the hosts file steps under Troubleshooting in the User Guide.".to_string()
        } else {
            format!("couldn't write the hosts file ({e}); run as administrator")
        }
    })?;
    // Forget cached answers so the change works straight away. Not waited for: while Windows is
    // busy with the hosts file this can take minutes, and the update is already done.
    let _ = Command::new("ipconfig").arg("/flushdns").creation_flags_no_window().spawn();
    Ok(text)
}

/// The error for a file another program has open (sharing or lock violation).
fn hosts_file_busy(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

// ---------------------------------------------------------------- upload speed limits

/// Sets (kbps > 0) or removes (0) a Windows QoS upload limit for a program. Needs administrator rights.
/// The policy matches the program's full path, so another program with the same file name is not
/// slowed down. For an "any version" pattern, one policy is made for each file it matches now.
/// Policies are named "Citadel limit <file> <tag>-<n>", the tag coming from the entry's own path,
/// so they can be found and removed again.
pub fn set_upload_limit(app_path: &str, kbps: u32) -> Result<(), String> {
    let file = app_path.rsplit(['\\', '/']).next().unwrap_or(app_path).replace('\'', "");
    let tag = fingerprint(&app_path.to_lowercase());
    let prefix = format!("Citadel limit {file} {tag}");
    // Remove this entry's earlier policies, and the old file-name-only policy of version 1.0.0.
    let mut script = format!(
        "Remove-NetQosPolicy -Name 'Citadel limit {file}' -Confirm:$false -ErrorAction SilentlyContinue; \
         Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object {{ $_.Name.StartsWith('{prefix}') }} | \
         Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue;"
    );
    if kbps > 0 {
        let targets = crate::model::expand_app(app_path);
        if targets.is_empty() {
            return Err("this pattern matches no file right now".into());
        }
        let bits = kbps as u64 * 8 * 1000;
        for (i, full) in targets.iter().enumerate() {
            let full = full.replace('\'', "''");
            script.push_str(&format!(
                " New-NetQosPolicy -Name '{prefix}-{i}' -AppPathNameMatchCondition '{full}' -ThrottleRateActionBitsPerSecond {bits} -ErrorAction Stop | Out-Null;"
            ));
        }
    }
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .creation_flags_no_window()
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("Windows refused").to_string())
    }
}

/// Removes every upload-speed limit Citadel made (all QoS policies named "Citadel limit ...").
pub fn remove_all_limits() -> Result<(), String> {
    let script = "Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Name.StartsWith('Citadel limit') } | Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags_no_window()
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("Windows refused").to_string())
    }
}

/// Removes the upload-limit policies of apps that were deleted from the list (in the background;
/// nothing happens without administrator rights, and the policies are harmless leftovers then).
pub fn remove_limits(paths: Vec<String>) {
    if paths.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        for p in paths {
            let _ = set_upload_limit(&p, 0);
        }
    });
}

trait NoWindow {
    fn creation_flags_no_window(&mut self) -> &mut Self;
}

impl NoWindow for Command {
    fn creation_flags_no_window(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
    }
}
