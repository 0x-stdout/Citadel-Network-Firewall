// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Everything Citadel changes on a PC, and the code that puts it all back. `citadel.exe -uninstall`
//! runs [`remove_everything`]; the installer's uninstaller runs `-uninstall -purge`, which also
//! deletes Citadel's settings, lists and logs, so nothing is left behind.
//!
//! What Citadel changes, and where each change is undone:
//!   1. Windows Filtering Platform: its provider, sublayer and filters   -> `wfp::uninstall`
//!   2. The hosts file: one marked section of website names              -> `extras::remove_hosts_section`
//!   3. Task Scheduler: the "Citadel" start-with-Windows task            -> `extras::set_autostart(false)`
//!   4. QoS: upload-limit policies named "Citadel limit ..."             -> `extras::remove_all_limits`
//!   5. Windows Defender Firewall, if Citadel switched it off            -> `extras::restore_defender_if_ours`
//!   6. Its settings, lists and logs (only with `-purge`)                -> `data_folders` + remove
//! The installer itself removes the program files, the shortcuts and its "run as administrator"
//! registry value.

use std::path::{Path, PathBuf};

/// Names that only Citadel's data folder holds. A folder called "Citadel" with none of them in it
/// is somebody else's and is left alone.
const KNOWN: [&str; 8] = [
    "profile.json",
    "profile.dat",
    "citadel.log",
    "activity.txt",
    "activity.old.txt",
    "diagnostics.txt",
    "defender-off.flag",
    "lists",
];

/// Is this folder Citadel's own data folder?
pub fn looks_like_citadel_data(dir: &Path) -> bool {
    dir.file_name().map(|n| n.eq_ignore_ascii_case("Citadel")).unwrap_or(false) && KNOWN.iter().any(|f| dir.join(f).exists())
}

/// Citadel's data folders: this user's, and those of the other Windows accounts under `users_root`
/// (the uninstaller may run as a different administrator than the one who used Citadel). The folder
/// of the running program itself is never included.
pub fn data_folders(users_root: &Path) -> Vec<PathBuf> {
    let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf()));
    let mut out: Vec<PathBuf> = vec![];
    let mut add = |p: PathBuf| {
        if Some(&p) != exe_dir.as_ref() && looks_like_citadel_data(&p) && !out.contains(&p) {
            out.push(p);
        }
    };
    add(crate::model::data_dir());
    if let Ok(rd) = std::fs::read_dir(users_root) {
        for e in rd.flatten() {
            add(e.path().join("AppData").join("Roaming").join("Citadel"));
        }
    }
    out
}

fn users_root() -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(format!("{drive}\\Users"))
}

/// Puts back everything Citadel changed. Each step runs even when an earlier one fails. With `purge`,
/// Citadel's settings, lists and logs are deleted as well. Returns what could not be undone
/// (empty = the PC is as it was before Citadel).
pub fn remove_everything(purge: bool) -> Vec<String> {
    let mut problems: Vec<String> = vec![];
    let mut check = |what: &str, r: Result<(), String>| {
        if let Err(e) = r {
            problems.push(format!("{what}: {e}"));
        }
    };
    check("filters", crate::wfp::uninstall());
    check("hosts file", crate::extras::remove_hosts_section().map(|_| ()));
    check("start with Windows", crate::extras::set_autostart(false));
    check("upload limits", crate::extras::remove_all_limits());
    let folders = data_folders(&users_root());
    for dir in &folders {
        check(
            "Windows Defender Firewall",
            crate::extras::restore_defender_if_ours(&dir.join("defender-off.flag")).map(|_| ()),
        );
    }
    if purge {
        // Nothing may be written to the data folder after this point (not even a log line).
        for dir in &folders {
            check("settings and logs", std::fs::remove_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display())));
        }
    }
    if !purge {
        let summary = if problems.is_empty() { "everything Citadel changed was undone".to_string() } else { problems.join("; ") };
        crate::activity::note(format!("uninstall: {summary}"));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("citadel-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn only_real_citadel_folders_are_recognised() {
        let root = temp("recognise");
        let real = root.join("Citadel");
        std::fs::create_dir_all(&real).unwrap();
        assert!(!looks_like_citadel_data(&real), "an empty folder is not recognised");
        std::fs::write(real.join("activity.txt"), "x").unwrap();
        assert!(looks_like_citadel_data(&real));
        let other = root.join("Other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("profile.json"), "{}").unwrap();
        assert!(!looks_like_citadel_data(&other), "a folder with another name is left alone");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn data_folders_of_other_accounts_are_found() {
        let users = temp("users");
        for (user, file) in [("alice", "profile.json"), ("bob", "citadel.log"), ("carol", "nothing.txt")] {
            let d = users.join(user).join("AppData").join("Roaming").join("Citadel");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(file), "x").unwrap();
        }
        let found = data_folders(&users);
        assert!(found.iter().any(|p| p.starts_with(users.join("alice"))));
        assert!(found.iter().any(|p| p.starts_with(users.join("bob"))));
        assert!(!found.iter().any(|p| p.starts_with(users.join("carol"))), "no Citadel file in it, so it is not Citadel's");
        let _ = std::fs::remove_dir_all(&users);
    }
}
