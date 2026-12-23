// Citadel - a simple firewall for Windows
// Copyright © 2026 Mukhtar. Licensed under the GNU General Public License, version 3 only.

//! "What is this?" facts about a program and the address it tried to reach, shown in the blocked
//! pop-up: the description, company and version stored inside the file, what kind of program it
//! is, and the name of the remote address. All of it is read on this PC (the address name is a
//! normal reverse-DNS lookup); nothing about the program is sent anywhere.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use windows_sys::Win32::Networking::WinSock::{GetNameInfoW, WSAStartup, AF_INET, IN_ADDR, SOCKADDR, SOCKADDR_IN, WSADATA};
use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

use crate::sys::wide;

/// What the file says about itself.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub description: String,
    pub company: String,
    pub version: String,
    /// Plain-words kind of program, from where it lives.
    pub kind: String,
}

static INFO: LazyLock<Mutex<HashMap<String, Info>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Facts for a program file (cached). Reading the file's version block is quick and local.
pub fn file_info(path: &str) -> Info {
    let key = path.to_lowercase();
    if let Ok(m) = INFO.lock() {
        if let Some(i) = m.get(&key) {
            return i.clone();
        }
    }
    let mut info = read_version(path).unwrap_or_default();
    info.kind = kind_of(path);
    if let Ok(mut m) = INFO.lock() {
        m.insert(key, info.clone());
    }
    info
}

/// Where the file lives tells a lot about what it is.
pub fn kind_of(path: &str) -> String {
    let p = path.to_lowercase().replace('/', "\\");
    let file = p.rsplit('\\').next().unwrap_or("");
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "c:\\windows".into()).to_lowercase();
    if file == "svchost.exe" {
        "Windows service host: it runs Windows services (it can carry several)".into()
    } else if p.contains("\\windowsapps\\") {
        "Microsoft Store app".into()
    } else if p.starts_with(&root) {
        "Part of Windows".into()
    } else if p.contains("\\windows defender\\") || p.contains("\\microsoft\\windows defender") {
        "Part of Microsoft Defender (Windows security)".into()
    } else if p.contains("\\programdata\\microsoft\\") {
        "Microsoft component (installed under ProgramData)".into()
    } else if p.contains("\\program files") {
        "Installed program".into()
    } else if p.contains("\\appdata\\") || p.contains("\\temp\\") || p.contains("\\downloads\\") {
        "Program in a user folder (not installed system-wide)".into()
    } else {
        "Program".into()
    }
}

fn read_version(path: &str) -> Option<Info> {
    let w = wide(path);
    unsafe {
        let mut h = 0u32;
        let size = GetFileVersionInfoSizeW(w.as_ptr(), &mut h);
        if size == 0 || size > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, buf.as_mut_ptr() as *mut _) == 0 {
            return None;
        }
        // The language/code-page pairs the file carries; English first as a fallback.
        let mut langs: Vec<String> = vec![];
        let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut n = 0u32;
        if VerQueryValueW(buf.as_ptr() as *const _, wide("\\VarFileInfo\\Translation").as_ptr(), &mut p, &mut n) != 0
            && !p.is_null()
            && n >= 4
        {
            let pairs = std::slice::from_raw_parts(p as *const u16, (n / 2) as usize);
            for c in pairs.chunks_exact(2) {
                langs.push(format!("{:04x}{:04x}", c[0], c[1]));
            }
        }
        langs.push("040904b0".into());
        langs.push("040904e4".into());
        let get = |name: &str| -> String {
            for l in &langs {
                let q = wide(&format!("\\StringFileInfo\\{l}\\{name}"));
                let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
                let mut n = 0u32;
                if VerQueryValueW(buf.as_ptr() as *const _, q.as_ptr(), &mut p, &mut n) != 0 && !p.is_null() && n > 1 {
                    let s = std::slice::from_raw_parts(p as *const u16, n as usize);
                    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                    let t = String::from_utf16_lossy(&s[..end]).trim().to_string();
                    if !t.is_empty() {
                        return t;
                    }
                }
            }
            String::new()
        };
        let mut description = get("FileDescription");
        if description.is_empty() {
            description = get("ProductName");
        }
        let version = {
            let v = get("ProductVersion");
            if v.is_empty() {
                get("FileVersion")
            } else {
                v
            }
        };
        let info = Info { description, company: get("CompanyName"), version, kind: String::new() };
        if info.description.is_empty() && info.company.is_empty() && info.version.is_empty() {
            None
        } else {
            Some(info)
        }
    }
}

// ------------------------------------------------------------------ names of addresses

#[derive(Default)]
struct Names {
    done: HashMap<String, Option<String>>,
    pending: HashSet<String>,
}

static NAMES: LazyLock<Mutex<Names>> = LazyLock::new(|| Mutex::new(Names::default()));

/// The registered name of an IPv4 address (reverse DNS). None while the lookup is running,
/// Some(None) when the address has no name or isn't IPv4.
pub fn host_name(addr: &str) -> Option<Option<String>> {
    let ip: std::net::Ipv4Addr = match addr.trim_matches(['[', ']']).parse() {
        Ok(ip) => ip,
        Err(_) => return Some(None),
    };
    let key = ip.to_string();
    let mut st = NAMES.lock().ok()?;
    if let Some(r) = st.done.get(&key) {
        return Some(r.clone());
    }
    if st.pending.contains(&key) || st.pending.len() >= 2 {
        return None;
    }
    st.pending.insert(key.clone());
    drop(st);
    std::thread::spawn(move || {
        let r = reverse(ip);
        if let Ok(mut st) = NAMES.lock() {
            st.pending.remove(&key);
            st.done.insert(key, r);
        }
    });
    None
}

fn reverse(ip: std::net::Ipv4Addr) -> Option<String> {
    unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        if WSAStartup(0x0202, &mut data) != 0 {
            return None;
        }
        let mut sa: SOCKADDR_IN = std::mem::zeroed();
        sa.sin_family = AF_INET as _;
        let mut a: IN_ADDR = std::mem::zeroed();
        a.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        sa.sin_addr = a;
        let mut host = [0u16; 256];
        // NI_NAMEREQD (4): fail instead of returning the number again.
        let r = GetNameInfoW(
            &sa as *const SOCKADDR_IN as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_IN>() as _,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            4,
        );
        if r != 0 {
            return None;
        }
        let end = host.iter().position(|&c| c == 0).unwrap_or(host.len());
        let s = String::from_utf16_lossy(&host[..end]);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

// ------------------------------------------------------------------ file fingerprint

#[derive(Default)]
struct Hashes {
    done: HashMap<String, Option<String>>,
    pending: HashSet<String>,
}

static HASHES: LazyLock<Mutex<Hashes>> = LazyLock::new(|| Mutex::new(Hashes::default()));

/// Programs bigger than this are not fingerprinted.
const MAX_HASH_BYTES: u64 = 300 * 1024 * 1024;

/// The SHA-256 fingerprint of a program file, as lower-case hex. None while it is being worked
/// out in the background, Some(None) when it can't be (file missing, too big).
pub fn file_hash(path: &str) -> Option<Option<String>> {
    let key = path.to_lowercase();
    let mut st = HASHES.lock().ok()?;
    if let Some(r) = st.done.get(&key) {
        return Some(r.clone());
    }
    if st.pending.contains(&key) || st.pending.len() >= 2 {
        return None;
    }
    st.pending.insert(key.clone());
    drop(st);
    let p = path.to_string();
    std::thread::spawn(move || {
        let r = sha256_file(&p);
        if let Ok(mut st) = HASHES.lock() {
            st.pending.remove(&key);
            st.done.insert(key, r);
        }
    });
    None
}

fn sha256_file(path: &str) -> Option<String> {
    use std::io::Read;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
        BCryptOpenAlgorithmProvider, BCRYPT_SHA256_ALGORITHM,
    };
    let mut f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > MAX_HASH_BYTES {
        return None;
    }
    unsafe {
        let mut alg: *mut core::ffi::c_void = std::ptr::null_mut();
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0) < 0 {
            return None;
        }
        let mut h: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut out = None;
        if BCryptCreateHash(alg, &mut h, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0) >= 0 {
            let mut buf = vec![0u8; 1 << 20];
            let mut ok = true;
            loop {
                let n = match f.read(&mut buf) {
                    Ok(n) => n,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                };
                if n == 0 {
                    break;
                }
                if BCryptHashData(h, buf.as_ptr(), n as u32, 0) < 0 {
                    ok = false;
                    break;
                }
            }
            let mut digest = [0u8; 32];
            if ok && BCryptFinishHash(h, digest.as_mut_ptr(), 32, 0) >= 0 {
                out = Some(digest.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        out
    }
}

/// The VirusTotal page for a file fingerprint.
pub fn virustotal_url(hash: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{hash}")
}

/// A web-search address for "what is this program?".
pub fn search_url(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let clean: String = file
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '+' })
        .collect();
    format!("https://www.google.com/search?q={clean}+what+is+this+process")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert!(kind_of(r"C:\Windows\System32\svchost.exe").contains("service host"));
        assert_eq!(kind_of(r"C:\Program Files\WindowsApps\x\y.exe"), "Microsoft Store app");
        assert_eq!(kind_of(r"C:\Program Files\Citadel\citadel.exe"), "Installed program");
        assert!(kind_of(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpCmdRun.exe").contains("Defender"));
        assert!(kind_of(r"C:\ProgramData\Microsoft\Other\x.exe").contains("ProgramData"));
        assert!(kind_of(r"C:\Users\a\AppData\Local\x\y.exe").contains("user folder"));
    }

    #[test]
    fn search_address() {
        assert_eq!(
            search_url(r"C:\p\windowspackagemanagerserver.exe"),
            "https://www.google.com/search?q=windowspackagemanagerserver.exe+what+is+this+process"
        );
        assert!(search_url(r"C:\p\a b&c.exe").contains("a+b+c.exe"));
    }

    #[test]
    fn virustotal_address() {
        assert_eq!(virustotal_url("ab12"), "https://www.virustotal.com/gui/file/ab12");
    }

    #[test]
    #[ignore]
    fn hash_of_known_file() {
        // An empty-ish check on a real Windows file: 64 hex characters.
        let h = sha256_file(r"C:\Windows\System32\notepad.exe").unwrap();
        assert_eq!(h.len(), 64);
    }

    #[test]
    fn names_of_non_ipv4() {
        assert_eq!(host_name("not an address"), Some(None));
    }

    #[test]
    #[ignore]
    fn windows_file_info() {
        let i = file_info(r"C:\Windows\System32\notepad.exe");
        assert!(i.company.contains("Microsoft"));
    }
}
