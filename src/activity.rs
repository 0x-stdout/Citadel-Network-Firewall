// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! `activity.txt` in Citadel's data folder: a plain-text trail of what Citadel did and when. Each
//! line is written the moment it happens, so the trail is still there if the PC jams or Citadel
//! is stopped. It stays small: past 300 KB the older part moves to `activity.old.txt`.

use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The last line written and when, so the same line is not written over and over.
static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
const MAX_BYTES: u64 = 300_000;

/// Adds one line, with the time to the millisecond. Never fails loudly: a log must not get in the
/// way. The same line twice within two seconds is written once.
pub fn note(text: impl AsRef<str>) {
    let text = text.as_ref();
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, at)) = last.as_ref() {
        if t == text && at.elapsed() < Duration::from_secs(2) {
            return;
        }
    }
    *last = Some((text.to_string(), Instant::now()));
    let dir = crate::model::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("activity.txt");
    if std::fs::metadata(&file).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&file, dir.join("activity.old.txt"));
    }
    let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&file) {
        let _ = writeln!(f, "{stamp}  {text}");
    }
}
