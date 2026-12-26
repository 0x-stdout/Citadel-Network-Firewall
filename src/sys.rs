// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Small Windows helpers: rights, services, Store apps, connections, paths.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

fn from_wide_buf(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}

// ---------------------------------------------------------------- rights

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut el as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && el.TokenIsElevated != 0
    }
}

fn shell_execute(verb: &str, file: &str, params: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let v = wide(verb);
    let f = wide(file);
    let p = wide(params);
    unsafe {
        let r = ShellExecuteW(
            null_mut(),
            v.as_ptr(),
            f.as_ptr(),
            if params.is_empty() { null() } else { p.as_ptr() },
            null(),
            SW_SHOWNORMAL,
        );
        r as isize > 32
    }
}

/// Start Citadel again with administrator rights (asks Windows for permission).
pub fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    shell_execute("runas", &exe.to_string_lossy(), "")
}

pub fn open_containing_folder(path: &str) {
    shell_execute("open", "explorer.exe", &format!("/select,\"{path}\""));
}

pub fn open_file(path: &str) {
    shell_execute("open", path, "");
}

pub fn beep() {
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(
            windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONASTERISK,
        );
    }
}

/// A full-screen app or presentation is in front (notifications stay quiet then).
pub fn busy_fullscreen() -> bool {
    use windows_sys::Win32::UI::Shell::SHQueryUserNotificationState;
    unsafe {
        let mut state = 0;
        if SHQueryUserNotificationState(&mut state) != 0 {
            return false;
        }
        matches!(state, 2..=4)
    }
}

/// Windows' own open/save file box. `filter` like "Programs|*.exe".
pub fn file_dialog(save: bool, title: &str, filter: &str, default_ext: &str) -> Option<String> {
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut f: Vec<u16> = filter.replace('|', "\0").encode_utf16().collect();
    f.extend([0, 0]);
    let t = wide(title);
    let ext = wide(default_ext);
    let mut buf = vec![0u16; 4096];
    unsafe {
        let mut o: OPENFILENAMEW = std::mem::zeroed();
        o.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        o.lpstrFilter = f.as_ptr();
        o.lpstrFile = buf.as_mut_ptr();
        o.nMaxFile = buf.len() as u32;
        o.lpstrTitle = t.as_ptr();
        o.lpstrDefExt = if default_ext.is_empty() { null() } else { ext.as_ptr() };
        o.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | if save { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST };
        let ok = if save { GetSaveFileNameW(&mut o) } else { GetOpenFileNameW(&mut o) };
        if ok == 0 {
            return None;
        }
    }
    Some(from_wide_buf(&buf))
}

// ---------------------------------------------------------------- services

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display: String,
    pub running: bool,
}

pub fn list_services() -> Vec<ServiceInfo> {
    use windows_sys::Win32::System::Services::*;
    let mut out = vec![];
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return out;
        }
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            null_mut(),
            0,
            &mut needed,
            &mut count,
            &mut resume,
            null(),
        );
        let mut buf = vec![0u8; needed as usize + 4096];
        resume = 0;
        if EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut needed,
            &mut count,
            &mut resume,
            null(),
        ) != 0
        {
            let items = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            );
            for it in items {
                out.push(ServiceInfo {
                    name: from_wide_ptr(it.lpServiceName),
                    display: from_wide_ptr(it.lpDisplayName),
                    running: it.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING,
                });
            }
        }
        CloseServiceHandle(scm);
    }
    out.sort_by_key(|s| s.display.to_lowercase());
    out
}

/// Security descriptor matching a service's own SID ("NT SERVICE\name").
pub fn service_sd(name: &str) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::LookupAccountNameW;
    unsafe {
        let account = wide(&format!("NT SERVICE\\{name}"));
        let mut sid = vec![0u8; 256];
        let mut sid_len = sid.len() as u32;
        let mut dom = vec![0u16; 256];
        let mut dom_len = dom.len() as u32;
        let mut use_ = 0;
        if LookupAccountNameW(
            null(),
            account.as_ptr(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        ) == 0
        {
            return None;
        }
        let mut sid_str: *mut u16 = null_mut();
        if ConvertSidToStringSidW(sid.as_mut_ptr() as *mut c_void, &mut sid_str) == 0 {
            return None;
        }
        let s = from_wide_ptr(sid_str);
        LocalFree(sid_str as *mut c_void);
        let sddl = wide(&format!("O:LSD:(A;;CC;;;{s})"));
        let mut psd: *mut c_void = null_mut();
        let mut size = 0u32;
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut psd, &mut size) == 0 {
            return None;
        }
        let bytes = std::slice::from_raw_parts(psd as *const u8, size as usize).to_vec();
        LocalFree(psd);
        Some(bytes)
    }
}

/// Binary SID for a Store app's package SID string ("S-1-15-2-...").
pub fn package_sid(s: &str) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::GetLengthSid;
    unsafe {
        let w = wide(s);
        let mut psid: *mut c_void = null_mut();
        if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
            return None;
        }
        let len = GetLengthSid(psid);
        let bytes = std::slice::from_raw_parts(psid as *const u8, len as usize).to_vec();
        LocalFree(psid);
        Some(bytes)
    }
}

// ---------------------------------------------------------------- Store (UWP) apps

#[derive(Clone, Debug)]
pub struct UwpInfo {
    pub sid: String,
    pub name: String,
    pub moniker: String,
}

fn reg_string(key: windows_sys::Win32::System::Registry::HKEY, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};
    unsafe {
        let v = wide(value);
        let mut buf = vec![0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        if RegGetValueW(key, null(), v.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr() as *mut c_void, &mut size) != 0 {
            return None;
        }
        Some(from_wide_buf(&buf))
    }
}

fn indirect(s: &str) -> String {
    if !s.starts_with('@') {
        return s.to_string();
    }
    use windows_sys::Win32::UI::Shell::SHLoadIndirectString;
    unsafe {
        let src = wide(s);
        let mut buf = vec![0u16; 512];
        if SHLoadIndirectString(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, null_mut()) == 0 {
            let t = from_wide_buf(&buf);
            if !t.is_empty() {
                return t;
            }
        }
    }
    String::new()
}

pub fn list_uwp() -> Vec<UwpInfo> {
    use windows_sys::Win32::System::Registry::*;
    let mut out = vec![];
    let path = wide("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings");
    unsafe {
        let mut root: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut root) != 0 {
            return out;
        }
        let mut i = 0u32;
        loop {
            let mut name = vec![0u16; 256];
            let mut len = name.len() as u32;
            let r = RegEnumKeyExW(root, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut());
            if r != 0 {
                break;
            }
            i += 1;
            let sid = from_wide_buf(&name);
            let mut sub: HKEY = null_mut();
            if RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &mut sub) == 0 {
                let moniker = reg_string(sub, "Moniker").unwrap_or_default();
                let mut disp = indirect(&reg_string(sub, "DisplayName").unwrap_or_default());
                if disp.is_empty() {
                    disp = moniker.clone();
                }
                RegCloseKey(sub);
                if !moniker.is_empty() {
                    out.push(UwpInfo { sid, name: disp, moniker });
                }
            }
        }
        RegCloseKey(root);
    }
    out.sort_by_key(|u| u.name.to_lowercase());
    out
}

// ---------------------------------------------------------------- finding files for path patterns

/// Install folders of Microsoft Store apps, from Windows' package list
/// (the WindowsApps folder itself can't be listed, even by administrators).
pub fn package_roots() -> Vec<String> {
    use windows_sys::Win32::System::Registry::*;
    let mut out = vec![];
    let path = wide("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages");
    unsafe {
        let mut root: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut root) != 0 {
            return out;
        }
        let mut i = 0u32;
        loop {
            let mut name = vec![0u16; 512];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(root, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) != 0 {
                break;
            }
            i += 1;
            let mut sub: HKEY = null_mut();
            if RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &mut sub) == 0 {
                if let Some(folder) = reg_string(sub, "PackageRootFolder") {
                    if !folder.is_empty() {
                        out.push(folder);
                    }
                }
                RegCloseKey(sub);
            }
        }
        RegCloseKey(root);
    }
    out
}

/// Full paths of the programs running right now.
pub fn running_paths() -> Vec<String> {
    use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
    let mut pids = vec![0u32; 4096];
    let mut needed = 0u32;
    let ok = unsafe { K32EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) };
    if ok == 0 {
        return vec![];
    }
    pids.truncate(needed as usize / 4);
    let mut out: Vec<String> = pids.into_iter().filter_map(process_path).filter(|p| p.contains('\\')).collect();
    out.sort_by_key(|p| p.to_lowercase());
    out.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    out
}

/// Files a path pattern could mean, found without listing folders: running programs, and
/// Store-app install folders joined with the rest of the pattern.
pub fn candidate_files(pattern: &str) -> Vec<String> {
    let mut out = running_paths();
    let parts: Vec<&str> = pattern.split(['\\', '/']).collect();
    for root in package_roots() {
        let n = root.trim_end_matches('\\').split('\\').count();
        if n >= parts.len() {
            continue;
        }
        let tail = &parts[n..];
        if tail.iter().any(|t| t.contains('*') || t.contains('?')) {
            continue;
        }
        out.push(format!("{}\\{}", root.trim_end_matches('\\'), tail.join("\\")));
    }
    out
}

// ---------------------------------------------------------------- processes and paths

pub fn process_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 4 {
        return Some("System".into());
    }
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// The drive letters and the device names behind them ("\device\harddiskvolume3" -> "C:").
/// They are read once and refreshed every 30 seconds. Looking them up again for every blocked
/// packet cost 26 system calls each time, which added up when thousands of packets were blocked
/// every second.
struct DriveMap {
    read_at: Option<std::time::Instant>,
    list: Vec<(String, String)>,
}

static DRIVES: std::sync::Mutex<DriveMap> = std::sync::Mutex::new(DriveMap { read_at: None, list: Vec::new() });

fn read_drives() -> Vec<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut out = vec![];
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let w = wide(&drive);
        buf.fill(0);
        let n = unsafe { QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        let dev = from_wide_buf(&buf).to_lowercase();
        if !dev.is_empty() {
            out.push((dev, drive));
        }
    }
    out
}

/// Swaps a "\Device\HarddiskVolumeN\..." start for its drive letter, if one matches.
fn dos_from_device(path: &str, drives: &[(String, String)]) -> Option<String> {
    let lower = path.to_lowercase();
    for (dev, drive) in drives {
        if lower.starts_with(dev.as_str()) && lower[dev.len()..].starts_with('\\') {
            return Some(format!("{drive}{}", &path[dev.len()..]));
        }
    }
    None
}

/// "\device\harddiskvolume3\x\y.exe" -> "C:\x\y.exe".
pub fn device_to_dos(path: &str) -> String {
    use std::time::{Duration, Instant};
    if !path.to_lowercase().starts_with("\\device\\") {
        return path.to_string();
    }
    let mut g = match DRIVES.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let age = g.read_at.map(|t| t.elapsed());
    if age.map(|a| a > Duration::from_secs(30)).unwrap_or(true) {
        g.list = read_drives();
        g.read_at = Some(Instant::now());
    }
    if let Some(found) = dos_from_device(path, &g.list) {
        return found;
    }
    // A drive that was plugged in a moment ago: look again, but not more than once every 3 seconds.
    if g.read_at.map(|t| t.elapsed() > Duration::from_secs(3)).unwrap_or(true) {
        g.list = read_drives();
        g.read_at = Some(Instant::now());
        if let Some(found) = dos_from_device(path, &g.list) {
            return found;
        }
    }
    path.to_string()
}

// ---------------------------------------------------------------- connections

#[derive(Clone, Debug)]
pub struct Conn {
    pub protocol: &'static str,
    pub local: String,
    pub remote: String,
    pub state: &'static str,
    pub pid: u32,
    pub path: String,
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "Closed",
        2 => "Listening",
        3 => "SYN sent",
        4 => "SYN received",
        5 => "Established",
        6 => "FIN wait 1",
        7 => "FIN wait 2",
        8 => "Close wait",
        9 => "Closing",
        10 => "Last ACK",
        11 => "Time wait",
        12 => "Delete TCB",
        _ => "",
    }
}

fn port(p: u32) -> u16 {
    u16::from_be((p & 0xffff) as u16)
}

fn v4(a: u32) -> String {
    Ipv4Addr::from(a.to_ne_bytes()).to_string()
}

fn table(f: impl Fn(*mut c_void, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    f(null_mut(), &mut size);
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize + 4096];
        size = buf.len() as u32;
        if f(buf.as_mut_ptr() as *mut c_void, &mut size) == 0 {
            return Some(buf);
        }
    }
    None
}

pub fn connections() -> Vec<Conn> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    let mut out = vec![];
    unsafe {
        if let Some(buf) = table(|p, s| GetExtendedTcpTable(p, s, 1, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                out.push(Conn {
                    protocol: "TCP",
                    local: format!("{}:{}", v4(r.dwLocalAddr), port(r.dwLocalPort)),
                    remote: if r.dwState == 2 { String::new() } else { format!("{}:{}", v4(r.dwRemoteAddr), port(r.dwRemotePort)) },
                    state: tcp_state(r.dwState),
                    pid: r.dwOwningPid,
                    path: String::new(),
                });
            }
        }
        if let Some(buf) = table(|p, s| GetExtendedTcpTable(p, s, 1, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                out.push(Conn {
                    protocol: "TCP6",
                    local: format!("[{}]:{}", Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort)),
                    remote: if r.dwState == 2 { String::new() } else { format!("[{}]:{}", Ipv6Addr::from(r.ucRemoteAddr), port(r.dwRemotePort)) },
                    state: tcp_state(r.dwState),
                    pid: r.dwOwningPid,
                    path: String::new(),
                });
            }
        }
        if let Some(buf) = table(|p, s| GetExtendedUdpTable(p, s, 1, AF_INET, UDP_TABLE_OWNER_PID, 0)) {
            let t = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                out.push(Conn {
                    protocol: "UDP",
                    local: format!("{}:{}", v4(r.dwLocalAddr), port(r.dwLocalPort)),
                    remote: String::new(),
                    state: "",
                    pid: r.dwOwningPid,
                    path: String::new(),
                });
            }
        }
        if let Some(buf) = table(|p, s| GetExtendedUdpTable(p, s, 1, AF_INET6, UDP_TABLE_OWNER_PID, 0)) {
            let t = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                out.push(Conn {
                    protocol: "UDP6",
                    local: format!("[{}]:{}", Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort)),
                    remote: String::new(),
                    state: "",
                    pid: r.dwOwningPid,
                    path: String::new(),
                });
            }
        }
    }
    let mut cache: std::collections::HashMap<u32, String> = Default::default();
    for c in out.iter_mut() {
        c.path = cache
            .entry(c.pid)
            .or_insert_with(|| process_path(c.pid).unwrap_or_else(|| format!("PID {}", c.pid)))
            .clone();
    }
    out
}

// ---------------------------------------------------------------- profile encryption

/// Extra secret mixed into the encryption so other programs can't casually decrypt it.
const PROFILE_ENTROPY: &[u8] = b"Citadel profile v1";

/// Encrypts with Windows' data protection (DPAPI): only this Windows account on this PC can read it.
pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    dpapi(data, true)
}

/// Decrypts what `protect` wrote; None when it belongs to another account or PC, or was damaged.
pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    dpapi(data, false)
}

/// One log line sealed for the log file: "CL1:" and the hex of the DPAPI-protected text.
pub fn seal_log_line(line: &str) -> Option<String> {
    protect(line.as_bytes()).map(|b| format!("CL1:{}", hex(&b)))
}

/// The readable text of a log file: sealed lines are decrypted, plain lines kept as they are.
pub fn log_text(file: &[u8]) -> String {
    let mut out = String::new();
    for l in String::from_utf8_lossy(file).lines() {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        match l.strip_prefix("CL1:") {
            Some(h) => match unhex(h).and_then(|b| unprotect(&b)) {
                Some(b) => out.push_str(String::from_utf8_lossy(&b).trim_end()),
                None => out.push_str("(entry could not be decrypted)"),
            },
            None => out.push_str(l),
        }
        out.push_str("\r\n");
    }
    out
}

fn dpapi(data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut input = data.to_vec();
    let mut entropy = PROFILE_ENTROPY.to_vec();
    let inb = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
    let ent = CRYPT_INTEGER_BLOB { cbData: entropy.len() as u32, pbData: entropy.as_mut_ptr() };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    unsafe {
        let ok = if encrypt {
            let descr = wide("Citadel profile");
            CryptProtectData(&inb, descr.as_ptr(), &ent, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&inb, null_mut(), &ent, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as *mut c_void);
        Some(v)
    }
}

// ---------------------------------------------------------------- password-protected export

/// Header of a password-protected export file.
pub const EXPORT_MAGIC: &[u8] = b"CITADEL-EXPORT-1\n";
const EXPORT_ITERATIONS: u64 = 600_000;

fn random_bytes(n: usize) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut v = vec![0u8; n];
    let st = unsafe { BCryptGenRandom(null_mut(), v.as_mut_ptr(), n as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    (st >= 0).then_some(v)
}

/// A 256-bit key from the password (PBKDF2-SHA256, 600 000 rounds).
fn password_key(password: &str, salt: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::*;
    unsafe {
        let mut h: BCRYPT_ALG_HANDLE = null_mut();
        if BCryptOpenAlgorithmProvider(&mut h, BCRYPT_SHA256_ALGORITHM, null(), BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0 {
            return None;
        }
        let mut key = vec![0u8; 32];
        let pw = password.as_bytes();
        let st = BCryptDeriveKeyPBKDF2(
            h,
            pw.as_ptr(),
            pw.len() as u32,
            salt.as_ptr(),
            salt.len() as u32,
            EXPORT_ITERATIONS,
            key.as_mut_ptr(),
            32,
            0,
        );
        BCryptCloseAlgorithmProvider(h, 0);
        (st >= 0).then_some(key)
    }
}

/// AES-256-GCM through Windows CNG. Encrypt fills `tag`; decrypt checks it (None on a wrong password).
fn aes_gcm(key: &[u8], nonce: &mut [u8], tag: &mut [u8], input: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::*;
    unsafe {
        let mut alg: BCRYPT_ALG_HANDLE = null_mut();
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, null(), 0) < 0 {
            return None;
        }
        let mode: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
        let mut result = None;
        if BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, mode.as_ptr() as *const u8, (mode.len() * 2) as u32, 0) >= 0 {
            let mut hkey: BCRYPT_KEY_HANDLE = null_mut();
            if BCryptGenerateSymmetricKey(alg, &mut hkey, null_mut(), 0, key.as_ptr(), key.len() as u32, 0) >= 0 {
                let mut info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = std::mem::zeroed();
                info.cbSize = std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32;
                info.dwInfoVersion = 1;
                info.pbNonce = nonce.as_mut_ptr();
                info.cbNonce = nonce.len() as u32;
                info.pbTag = tag.as_mut_ptr();
                info.cbTag = tag.len() as u32;
                let mut out = vec![0u8; input.len()];
                let mut written = 0u32;
                let info_ptr = &info as *const _ as *const c_void;
                let st = if encrypt {
                    BCryptEncrypt(hkey, input.as_ptr(), input.len() as u32, info_ptr, null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut written, 0)
                } else {
                    BCryptDecrypt(hkey, input.as_ptr(), input.len() as u32, info_ptr, null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut written, 0)
                };
                if st >= 0 {
                    out.truncate(written as usize);
                    result = Some(out);
                }
                BCryptDestroyKey(hkey);
            }
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        result
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The stored form of a lock password: "salt:key" (PBKDF2-SHA256). The password itself is never kept.
pub fn make_lock(password: &str) -> Option<String> {
    let salt = random_bytes(16)?;
    let key = password_key(password, &salt)?;
    Some(format!("{}:{}", hex(&salt), hex(&key)))
}

/// Is this the lock password? (Compared in constant time.)
pub fn check_lock(stored: &str, password: &str) -> bool {
    let Some((s, k)) = stored.split_once(':') else { return false };
    let (Some(salt), Some(want)) = (unhex(s), unhex(k)) else { return false };
    let Some(got) = password_key(password, &salt) else { return false };
    got.len() == want.len() && got.iter().zip(&want).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Encrypts an export with a password: header, salt (16), nonce (12), tag (16), then the data.
pub fn seal_with_password(data: &[u8], password: &str) -> Option<Vec<u8>> {
    let salt = random_bytes(16)?;
    let mut nonce = random_bytes(12)?;
    let key = password_key(password, &salt)?;
    let mut tag = vec![0u8; 16];
    let ct = aes_gcm(&key, &mut nonce, &mut tag, data, true)?;
    let mut out = EXPORT_MAGIC.to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Opens a password-protected export; None when the password is wrong or the file was changed.
pub fn open_with_password(file: &[u8], password: &str) -> Option<Vec<u8>> {
    let body = file.strip_prefix(EXPORT_MAGIC)?;
    if body.len() < 44 {
        return None;
    }
    let (salt, rest) = body.split_at(16);
    let (nonce, rest) = rest.split_at(12);
    let (tag, ct) = rest.split_at(16);
    let key = password_key(password, salt)?;
    aes_gcm(&key, &mut nonce.to_vec(), &mut tag.to_vec(), ct, false)
}

// ---------------------------------------------------------------- app icons

/// The program's own icon as RGBA pixels (width, height, pixels), like Explorer shows it.
pub fn file_icon(path: &str) -> Option<(usize, usize, Vec<u8>)> {
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
    if !std::path::Path::new(path).exists() {
        return None;
    }
    unsafe {
        let w = wide(path);
        let mut info: SHFILEINFOW = std::mem::zeroed();
        let ok = SHGetFileInfoW(
            w.as_ptr(),
            0,
            &mut info,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if ok == 0 || info.hIcon.is_null() {
            return None;
        }
        let mut ii: ICONINFO = std::mem::zeroed();
        if GetIconInfo(info.hIcon, &mut ii) == 0 {
            DestroyIcon(info.hIcon);
            return None;
        }
        let read = |bmp: HBITMAP| -> Option<(usize, usize, Vec<u8>)> {
            if bmp.is_null() {
                return None;
            }
            let mut b: BITMAP = std::mem::zeroed();
            if GetObjectW(bmp, std::mem::size_of::<BITMAP>() as i32, &mut b as *mut _ as *mut c_void) == 0 {
                return None;
            }
            let (bw, bh) = (b.bmWidth as usize, b.bmHeight as usize);
            if bw == 0 || bh == 0 || bw > 256 || bh > 512 {
                return None;
            }
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = bw as i32;
            bi.bmiHeader.biHeight = -(bh as i32);
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            let mut buf = vec![0u8; bw * bh * 4];
            let dc = CreateCompatibleDC(null_mut());
            let n = GetDIBits(dc, bmp, 0, bh as u32, buf.as_mut_ptr() as *mut c_void, &mut bi, DIB_RGB_COLORS);
            DeleteDC(dc);
            if n == 0 {
                return None;
            }
            Some((bw, bh, buf))
        };
        let color = read(ii.hbmColor);
        let mask = read(ii.hbmMask);
        if !ii.hbmColor.is_null() {
            DeleteObject(ii.hbmColor);
        }
        if !ii.hbmMask.is_null() {
            DeleteObject(ii.hbmMask);
        }
        DestroyIcon(info.hIcon);
        let (bw, bh, mut px) = color?;
        let has_alpha = px.chunks(4).any(|c| c[3] != 0);
        for (i, c) in px.chunks_mut(4).enumerate() {
            c.swap(0, 2); // BGRA -> RGBA
            if !has_alpha {
                // Old-style icons: transparency comes from the mask (white = see-through).
                let see_through = mask
                    .as_ref()
                    .map(|(_, _, m)| m.get(i * 4).copied().unwrap_or(0) != 0)
                    .unwrap_or(false);
                c[3] = if see_through { 0 } else { 255 };
            }
        }
        Some((bw, bh, px))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_become_drive_paths() {
        let d = vec![
            ("\\device\\harddiskvolume3".to_string(), "C:".to_string()),
            ("\\device\\harddiskvolume31".to_string(), "D:".to_string()),
        ];
        assert_eq!(
            dos_from_device("\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe", &d).as_deref(),
            Some("C:\\Windows\\System32\\svchost.exe")
        );
        // Volume 31 must not be taken for volume 3.
        assert_eq!(dos_from_device("\\Device\\HarddiskVolume31\\a.exe", &d).as_deref(), Some("D:\\a.exe"));
        assert_eq!(dos_from_device("\\Device\\Mup\\server\\share", &d), None);
        assert_eq!(dos_from_device("C:\\already\\fine.exe", &d), None);
    }
}
