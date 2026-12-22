// Citadel - a simple firewall for Windows
// Copyright © 2026 Mukhtar. Licensed under the GNU General Public License, version 3 only.

//! Interface languages. The English text in the code is the key: `t("Add app")` returns the
//! chosen language's version, or the English text itself when there is no translation. Language
//! files are plain text (`English<TAB>translation`, one per line) under assets/lang/.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;

/// (code, name in its own language, file contents). The first entry is English (no file).
pub const LANGS: &[(&str, &str, &str)] = &[
    ("", "English", ""),
    ("es", "Español", include_str!("../assets/lang/es.txt")),
    ("fr", "Français", include_str!("../assets/lang/fr.txt")),
    ("de", "Deutsch", include_str!("../assets/lang/de.txt")),
    ("pt", "Português (Brasil)", include_str!("../assets/lang/pt.txt")),
    ("it", "Italiano", include_str!("../assets/lang/it.txt")),
    ("tr", "Türkçe", include_str!("../assets/lang/tr.txt")),
    ("nl", "Nederlands", include_str!("../assets/lang/nl.txt")),
    ("pl", "Polski", include_str!("../assets/lang/pl.txt")),
    ("id", "Bahasa Indonesia", include_str!("../assets/lang/id.txt")),
    ("ru", "Русский", include_str!("../assets/lang/ru.txt")),
];

static CURRENT: AtomicUsize = AtomicUsize::new(0);

fn parse(data: &'static str) -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::new();
    for line in data.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('\t') {
            if !v.trim().is_empty() {
                m.insert(k, v);
            }
        }
    }
    m
}

static MAPS: LazyLock<Vec<HashMap<&'static str, &'static str>>> = LazyLock::new(|| LANGS.iter().map(|l| parse(l.2)).collect());

/// Chooses the language by its code ("" or an unknown code means English).
pub fn set(code: &str) {
    let i = LANGS.iter().position(|l| l.0 == code).unwrap_or(0);
    CURRENT.store(i, Ordering::Relaxed);
}

/// The text in the chosen language.
pub fn t(s: &str) -> String {
    let i = CURRENT.load(Ordering::Relaxed);
    if i == 0 {
        return s.to_string();
    }
    MAPS[i].get(s).map(|v| v.to_string()).unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_well_formed() {
        let english = &MAPS[1];
        assert!(english.len() > 150);
        for (i, l) in LANGS.iter().enumerate().skip(1) {
            let m = &MAPS[i];
            // Every language has the same keys as the first one.
            for k in english.keys() {
                assert!(m.contains_key(k), "{} is missing: {k}", l.0);
            }
            assert_eq!(m.len(), english.len(), "{} has extra keys", l.0);
            for (k, v) in m {
                // Symbols that are kept in front of a text must be kept in the translation.
                let lead: String = k.chars().take_while(|c| !c.is_alphanumeric() && *c != '(' && *c != '1' && *c != '2').collect();
                assert!(v.starts_with(lead.as_str()), "{}: lost the symbol in {k}", l.0);
            }
        }
    }

    #[test]
    fn falls_back_to_english() {
        set("es");
        assert_eq!(t("Cancel"), "Cancelar");
        assert_eq!(t("a text nobody translated"), "a text nobody translated");
        set("");
        assert_eq!(t("Cancel"), "Cancel");
    }
}
