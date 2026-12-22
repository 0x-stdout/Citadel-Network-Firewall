// Citadel - a simple firewall for Windows
// Copyright © 2026 Mukhtar. Licensed under the GNU General Public License, version 3 only.

//! Digital-signature checks for programs: is the file signed (inside the file, or by a Windows
//! catalog), by whom, and does the signature still match the file? Also spots programs that wear
//! the name of a core Windows file but sit somewhere else. Nothing is sent anywhere: Windows
//! checks the signature locally against the certificates it already trusts.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING};

use crate::sys::wide;

/// What the signature check found.
#[derive(Clone, Debug, PartialEq)]
pub enum Trust {
    /// A valid signature by this publisher.
    Signed(String),
    /// No signature at all.
    Unsigned,
    /// A signature that Windows doesn't accept, with the reason.
    Invalid(String),
}

#[derive(Default)]
struct State {
    done: HashMap<String, Trust>,
    pending: HashSet<String>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

/// At most this many files are checked in the background at the same time.
const MAX_PENDING: usize = 3;

/// The cached result for a file. If it isn't known yet, the check starts in the background and
/// this returns None; ask again a moment later.
pub fn status(path: &str) -> Option<Trust> {
    let key = path.to_lowercase();
    let mut st = STATE.lock().ok()?;
    if let Some(t) = st.done.get(&key) {
        return Some(t.clone());
    }
    if st.pending.contains(&key) || st.pending.len() >= MAX_PENDING {
        return None;
    }
    st.pending.insert(key.clone());
    drop(st);
    let p = path.to_string();
    std::thread::spawn(move || {
        let t = verify(&p);
        if let Ok(mut st) = STATE.lock() {
            st.pending.remove(&key);
            st.done.insert(key, t);
        }
    });
    None
}

/// Checks right now (and refreshes the cache). Used by "Check access".
pub fn check_now(path: &str) -> Trust {
    let t = verify(path);
    if let Ok(mut st) = STATE.lock() {
        st.done.insert(path.to_lowercase(), t.clone());
    }
    t
}

/// Is this file Citadel itself?
pub fn is_self(path: &str) -> bool {
    std::env::current_exe()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case(path))
        .unwrap_or(false)
}

/// Why this program deserves a warning, if it does.
pub fn warning(path: &str, trust: &Trust) -> Option<String> {
    if is_self(path) {
        return None;
    }
    if let Some(w) = impostor(path, trust) {
        return Some(w);
    }
    match trust {
        Trust::Signed(_) => None,
        Trust::Unsigned => Some("Not digitally signed, so Windows can't tell who made it.".into()),
        Trust::Invalid(why) => Some(format!("Its digital signature isn't valid: {why}")),
    }
}

/// Names of core Windows programs that malware likes to copy.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "explorer.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "conhost.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "ctfmon.exe",
];

/// A program named like a core Windows file but outside the Windows folder, or inside it but not
/// signed by Microsoft.
pub fn impostor(path: &str, trust: &Trust) -> Option<String> {
    let lower = path.to_lowercase().replace('/', "\\");
    let name = lower.rsplit('\\').next().unwrap_or("");
    if !SYSTEM_NAMES.contains(&name) {
        return None;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()).to_lowercase();
    let inside = lower.starts_with(&format!("{}\\", root.trim_end_matches('\\')));
    if !inside {
        return Some(format!(
            "Named like the Windows file {name} but not in the Windows folder — a common disguise for malware."
        ));
    }
    match trust {
        Trust::Signed(p) if p.to_lowercase().contains("microsoft") => None,
        _ => Some(format!("Named like the Windows file {name} but not signed by Microsoft.")),
    }
}

// ---------------------------------------------------------------- Windows calls

const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B0001;

fn reason(code: u32) -> String {
    match code {
        0x800B0101 => "the certificate has expired".into(),
        0x800B0109 | 0x800B0112 => "the certificate chain isn't trusted".into(),
        0x800B010A => "the certificate chain is incomplete".into(),
        0x800B0111 | 0x800B0004 => "the publisher isn't trusted".into(),
        0x80096010 => "the file was changed after it was signed".into(),
        0x80096004 => "the signature is damaged".into(),
        0x800B010C => "the certificate was revoked".into(),
        c => format!("Windows error 0x{c:08X}"),
    }
}

/// Runs WinVerifyTrust on prepared data. Returns the result code and the signer's name.
unsafe fn run_verify(data: &mut WINTRUST_DATA) -> (u32, Option<String>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    // Never go to the network: only certificates and lists Windows already has.
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let r = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut WINTRUST_DATA as *mut _) as u32;
    let mut name = None;
    let pd = WTHelperProvDataFromStateData(data.hWVTStateData);
    if !pd.is_null() {
        let sgnr = WTHelperGetProvSignerFromChain(pd, 0, 0, 0);
        if !sgnr.is_null() {
            let cert = WTHelperGetProvCertFromChain(sgnr, 0);
            if !cert.is_null() && !(*cert).pCert.is_null() {
                let mut buf = [0u16; 256];
                let n = CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), buf.as_mut_ptr(), 256);
                if n > 1 {
                    name = Some(String::from_utf16_lossy(&buf[..(n as usize - 1)]));
                }
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut WINTRUST_DATA as *mut _);
    (r, name)
}

/// The signature inside the file itself.
fn verify_embedded(path_w: &[u16]) -> (u32, Option<String>) {
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = path_w.as_ptr();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        run_verify(&mut data)
    }
}

/// Windows' own files are signed through catalogs instead of inside the file.
fn verify_catalog(path_w: &[u16]) -> Option<(u32, Option<String>)> {
    unsafe {
        let h = CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut result = None;
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        let mut admin: isize = 0;
        if CryptCATAdminCalcHashFromFileHandle(h, &mut len, hash.as_mut_ptr(), 0) != 0
            && CryptCATAdminAcquireContext(&mut admin, std::ptr::null(), 0) != 0
        {
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut());
            if cat != 0 {
                let mut info: CATALOG_INFO = std::mem::zeroed();
                info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                    let tag: String = hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect();
                    let tag_w = wide(&tag);
                    let mut ci: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                    ci.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                    ci.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
                    ci.pcwszMemberTag = tag_w.as_ptr();
                    ci.pcwszMemberFilePath = path_w.as_ptr();
                    ci.hMemberFile = h;
                    ci.pbCalculatedFileHash = hash.as_mut_ptr();
                    ci.cbCalculatedFileHash = len;
                    ci.hCatAdmin = admin;
                    let mut data: WINTRUST_DATA = std::mem::zeroed();
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.Anonymous.pCatalog = &mut ci;
                    result = Some(run_verify(&mut data));
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        if admin != 0 {
            CryptCATAdminReleaseContext(admin, 0);
        }
        CloseHandle(h);
        result
    }
}

/// Checks one file.
pub fn verify(path: &str) -> Trust {
    if !std::path::Path::new(path).is_file() {
        return Trust::Unsigned;
    }
    let w = wide(path);
    let (code, name) = verify_embedded(&w);
    if code == 0 {
        return Trust::Signed(name.unwrap_or_else(|| "an unnamed publisher".into()));
    }
    if matches!(code, TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN) {
        return match verify_catalog(&w) {
            Some((0, n)) => Trust::Signed(n.unwrap_or_else(|| "Microsoft Windows".into())),
            Some((c, _)) if !matches!(c, TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN) => {
                Trust::Invalid(reason(c))
            }
            _ => Trust::Unsigned,
        };
    }
    Trust::Invalid(reason(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impostor_names() {
        let t = Trust::Unsigned;
        assert!(impostor("C:\\Users\\x\\Downloads\\svchost.exe", &t).is_some());
        assert!(impostor("C:\\Users\\x\\Downloads\\notepad.exe", &t).is_none());
        assert!(impostor("C:\\Windows\\System32\\svchost.exe", &Trust::Signed("Microsoft Windows".into())).is_none());
        assert!(impostor("C:\\Windows\\System32\\svchost.exe", &t).is_some());
    }

    #[test]
    fn warnings() {
        assert!(warning("C:\\a\\b.exe", &Trust::Signed("Acme".into())).is_none());
        assert!(warning("C:\\a\\b.exe", &Trust::Unsigned).is_some());
        assert!(warning("C:\\a\\b.exe", &Trust::Invalid("x".into())).is_some());
    }

    // Runs only on Windows machines: a core Windows file is signed (by catalog or inside).
    #[test]
    #[ignore]
    fn windows_file_is_signed() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let t = verify(&format!("{root}\\System32\\notepad.exe"));
        assert!(matches!(t, Trust::Signed(_)), "{t:?}");
    }
}
