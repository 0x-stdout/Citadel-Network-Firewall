// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Update check: asks GitHub whether a newer release exists. Nothing is downloaded or
//! installed here; Citadel only tells the person and opens the download page.

use serde_json::Value;

/// GitHub "owner/repo" that publishes Citadel's releases.
pub const REPO: &str = "BigsmokeLondon/Citadel-Network-Firewall";

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    /// Version without the leading "v", e.g. "1.2.0".
    pub version: String,
    /// The release page.
    pub page: String,
    /// Direct link to the installer, when the release has one.
    pub installer: Option<String>,
}

/// Is `latest` a higher version than `current`? Compares dotted numbers ("1.10.0" > "1.9.2").
pub fn is_newer(latest: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim()
            .trim_start_matches(['v', 'V'])
            .split(['.', '-', '+'])
            .map_while(|p| p.parse::<u64>().ok())
            .collect()
    }
    let (a, b) = (parts(latest), parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// Reads GitHub's "latest release" answer.
pub fn parse_release(json: &str) -> Result<Release, String> {
    let v: Value = serde_json::from_str(json).map_err(|_| "unexpected answer from GitHub".to_string())?;
    let tag = v["tag_name"].as_str().ok_or("no release found")?;
    let version = tag.trim().trim_start_matches(['v', 'V']).to_string();
    let page = v["html_url"].as_str().unwrap_or("").to_string();
    let installer = v["assets"].as_array().and_then(|a| {
        a.iter()
            .filter_map(|x| x["browser_download_url"].as_str())
            .find(|u| u.to_ascii_lowercase().ends_with("-setup.exe"))
            .map(|u| u.to_string())
    });
    if version.is_empty() {
        return Err("no release found".into());
    }
    Ok(Release { version, page, installer })
}

/// Some(release) when GitHub has a newer version than this program.
pub fn check() -> Result<Option<Release>, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let body = crate::extras::download_text(&url)?;
    let rel = parse_release(&body)?;
    Ok(if is_newer(&rel.version, env!("CARGO_PKG_VERSION")) { Some(rel) } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert!(is_newer("1.1.2", "1.1.1"));
        assert!(is_newer("1.10.0", "1.9.2"));
        assert!(is_newer("v2.0", "1.9.9"));
        assert!(!is_newer("1.1.1", "1.1.1"));
        assert!(!is_newer("1.1.0", "1.1.1"));
        assert!(!is_newer("1.1", "1.1.0"));
    }

    #[test]
    fn release_answer_is_read() {
        let j = r#"{"tag_name":"v1.2.0","html_url":"https://github.com/x/y/releases/tag/v1.2.0",
            "assets":[{"browser_download_url":"https://github.com/x/y/releases/download/v1.2.0/Citadel-Setup.exe"},
                      {"browser_download_url":"https://github.com/x/y/releases/download/v1.2.0/Citadel-win-x64.zip"}]}"#;
        let r = parse_release(j).unwrap();
        assert_eq!(r.version, "1.2.0");
        assert!(r.installer.unwrap().ends_with("Citadel-Setup.exe"));
        assert!(parse_release("{}").is_err());
        assert!(parse_release("not json").is_err());
    }
}
