// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's data: apps, rules, blocklist, settings and how they are saved.
//! Values come from MECHANICS.md.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

pub const RULES_TXT: &str = include_str!("../assets/rules.txt");
pub const BLOCKLIST_TXT: &str = include_str!("../assets/blocklist.txt");

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

// ---------------------------------------------------------------- apps

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppKind {
    File,
    Service,
    Uwp,
    System,
}

pub fn app_kind(path: &str) -> AppKind {
    if path.eq_ignore_ascii_case("System") {
        AppKind::System
    } else if path.starts_with("S-1-15-2-") {
        AppKind::Uwp
    } else if path.contains('\\') || path.contains('/') {
        AppKind::File
    } else {
        AppKind::Service
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct AppEntry {
    pub path: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub added: i64,
    /// Unix time when the "allow" timer runs out.
    #[serde(default)]
    pub timer_end: Option<i64>,
    #[serde(default)]
    pub undeletable: bool,
    #[serde(default)]
    pub no_notify: bool,
    #[serde(default)]
    pub notes: String,
    /// Friendly name for services and UWP apps.
    #[serde(default)]
    pub display: String,
    /// Allowed, but only to this computer and the local network (no internet).
    #[serde(default)]
    pub lan_only: bool,
    /// Upload speed limit in kilobytes per second (0 = none). Windows can only limit uploads.
    #[serde(default)]
    pub upload_kbps: u32,
}

impl AppEntry {
    pub fn new(path: &str) -> Self {
        AppEntry {
            path: path.to_string(),
            enabled: false,
            added: now(),
            timer_end: None,
            undeletable: false,
            no_notify: false,
            notes: String::new(),
            display: String::new(),
            lan_only: false,
            upload_kbps: 0,
        }
    }
    /// A pattern (with * or ?) that keeps matching every version of an app.
    pub fn is_pattern(&self) -> bool {
        is_pattern(&self.path)
    }
    pub fn kind(&self) -> AppKind {
        app_kind(&self.path)
    }
    pub fn file_name(&self) -> String {
        if !self.display.is_empty() {
            return self.display.clone();
        }
        match self.kind() {
            AppKind::File => self
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&self.path)
                .to_string(),
            _ => self.path.clone(),
        }
    }
}

// ---------------------------------------------------------------- rules

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
pub enum Direction {
    #[default]
    Outbound,
    Inbound,
    Both,
}

impl Direction {
    pub fn from_code(c: u8) -> Self {
        match c {
            1 => Direction::Inbound,
            2 => Direction::Both,
            _ => Direction::Outbound,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Direction::Outbound => "Outbound",
            Direction::Inbound => "Inbound",
            Direction::Both => "Both",
        }
    }
    pub fn outbound(self) -> bool {
        matches!(self, Direction::Outbound | Direction::Both)
    }
    pub fn inbound(self) -> bool {
        matches!(self, Direction::Inbound | Direction::Both)
    }
}

pub fn protocol_label(p: u8) -> String {
    match p {
        0 => "Any".into(),
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => "IPv6".into(),
        47 => "GRE".into(),
        58 => "ICMPv6".into(),
        n => format!("#{n}"),
    }
}

pub const PROTOCOLS: [u8; 7] = [0, 6, 17, 1, 58, 2, 47];

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Rule {
    pub name: String,
    /// Remote side: `;`-separated ports, addresses, networks, ranges.
    #[serde(default)]
    pub remote: String,
    /// Local side, same syntax.
    #[serde(default)]
    pub local: String,
    #[serde(default)]
    pub dir: Direction,
    /// 0 = any.
    #[serde(default)]
    pub protocol: u8,
    /// 0 = any, 4 = IPv4 only, 6 = IPv6 only (ports-only rules).
    #[serde(default)]
    pub family: u8,
    #[serde(default)]
    pub block: bool,
    /// Apps the rule applies to; empty means every app.
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    /// Also applies to Windows service hosts.
    #[serde(default)]
    pub services: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub notes: String,
}

impl Rule {
    pub fn new() -> Self {
        Rule {
            name: String::new(),
            remote: String::new(),
            local: String::new(),
            dir: Direction::Outbound,
            protocol: 0,
            family: 0,
            block: false,
            apps: vec![],
            enabled: true,
            services: false,
            builtin: false,
            notes: String::new(),
        }
    }

    /// An allow rule with no apps, no addresses, no ports and any protocol lets every app
    /// connect anywhere — it would silently switch blocking off. Such rules are never applied.
    pub fn allows_everything(&self) -> bool {
        !self.block
            && self.apps.is_empty()
            && !self.services
            && self.remote.trim().is_empty()
            && self.local.trim().is_empty()
            && self.protocol == 0
    }

    /// An allow rule without apps: it applies to every app for its addresses/ports.
    pub fn allows_all_apps(&self) -> bool {
        !self.block && self.apps.is_empty() && !self.services
    }

    pub fn summary(&self) -> String {
        let mut parts = vec![];
        if !self.remote.is_empty() {
            parts.push(format!("remote {}", self.remote));
        }
        if !self.local.is_empty() {
            parts.push(format!("local {}", self.local));
        }
        if parts.is_empty() {
            "Any address and port".into()
        } else {
            parts.join(", ")
        }
    }
}

/// System rules and ready-made user rules shipped with Citadel (assets/rules.txt).
pub fn builtin_rules() -> (Vec<Rule>, Vec<Rule>) {
    let mut system = vec![];
    let mut presets = vec![];
    for line in RULES_TXT.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 9 {
            continue;
        }
        let rule = Rule {
            name: f[1].to_string(),
            remote: f[2].to_string(),
            local: f[3].to_string(),
            dir: Direction::from_code(f[4].parse().unwrap_or(0)),
            protocol: f[5].parse().unwrap_or(0),
            family: 0,
            block: false,
            apps: f[6]
                .split('|')
                .filter(|s| !s.is_empty())
                .map(expand_env)
                .collect(),
            enabled: f[8] == "1",
            services: f[7] == "1",
            builtin: f[0] == "system",
            notes: String::new(),
        };
        if f[0] == "system" {
            system.push(rule);
        } else {
            presets.push(Rule {
                enabled: false,
                ..rule
            });
        }
    }
    (system, presets)
}

pub fn expand_env(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("%systemroot%") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        return format!("{root}{}", &s[s.len() - rest.len()..]);
    }
    s.to_string()
}

// ---------------------------------------------------------------- blocklist

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockGroup {
    Spy,
    Update,
    Extra,
}

impl BlockGroup {
    pub const ALL: [BlockGroup; 3] = [BlockGroup::Spy, BlockGroup::Update, BlockGroup::Extra];
    pub fn label(self) -> &'static str {
        match self {
            BlockGroup::Spy => "Microsoft spying and telemetry",
            BlockGroup::Update => "Microsoft update",
            BlockGroup::Extra => "Microsoft applications",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            BlockGroup::Spy => "spy",
            BlockGroup::Update => "update",
            BlockGroup::Extra => "extra",
        }
    }
}

pub struct BlockEntry {
    pub group: BlockGroup,
    pub address: String,
}

pub fn blocklist() -> Vec<BlockEntry> {
    BLOCKLIST_TXT
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (g, a) = l.split_once('\t')?;
            let group = match g {
                "spy" => BlockGroup::Spy,
                "update" => BlockGroup::Update,
                _ => BlockGroup::Extra,
            };
            Some(BlockEntry {
                group,
                address: a.trim().to_string(),
            })
        })
        .collect()
}

/// 0 = disabled, 1 = allow, 2 = block.
pub fn block_state_label(s: u8) -> &'static str {
    match s {
        1 => "Allow",
        2 => "Block",
        _ => "Disable",
    }
}

// ---------------------------------------------------------------- rule syntax

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Addr {
    V4Net(u32, u8),
    V4Range(u32, u32),
    V6Net([u8; 16], u8),
}

impl Addr {
    pub fn is_v6(&self) -> bool {
        matches!(self, Addr::V6Net(..))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Endpoint {
    pub addr: Option<Addr>,
    pub port: Option<(u16, u16)>,
}

fn parse_port(s: &str) -> Result<(u16, u16), String> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let a: u16 = a.trim().parse().map_err(|_| format!("bad port \"{s}\""))?;
        let b: u16 = b.trim().parse().map_err(|_| format!("bad port \"{s}\""))?;
        if a > b {
            return Err(format!("bad port range \"{s}\""));
        }
        Ok((a, b))
    } else {
        let p: u16 = s.parse().map_err(|_| format!("bad port \"{s}\""))?;
        Ok((p, p))
    }
}

fn parse_v4(s: &str) -> Result<Addr, String> {
    if let Some((a, b)) = s.split_once('/') {
        let ip: Ipv4Addr = a.parse().map_err(|_| format!("bad address \"{s}\""))?;
        let p: u8 = b.parse().map_err(|_| format!("bad prefix \"{s}\""))?;
        if p > 32 {
            return Err(format!("bad prefix \"{s}\""));
        }
        Ok(Addr::V4Net(u32::from(ip), p))
    } else if let Some((a, b)) = s.split_once('-') {
        let x: Ipv4Addr = a.trim().parse().map_err(|_| format!("bad address \"{s}\""))?;
        let y: Ipv4Addr = b.trim().parse().map_err(|_| format!("bad address \"{s}\""))?;
        Ok(Addr::V4Range(u32::from(x), u32::from(y)))
    } else {
        let ip: Ipv4Addr = s.parse().map_err(|_| format!("bad address \"{s}\""))?;
        Ok(Addr::V4Net(u32::from(ip), 32))
    }
}

fn parse_v6(s: &str) -> Result<Addr, String> {
    let (a, p) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().map_err(|_| format!("bad prefix \"{s}\""))?),
        None => (s, 128),
    };
    let ip: Ipv6Addr = a.parse().map_err(|_| format!("bad address \"{s}\""))?;
    if p > 128 {
        return Err(format!("bad prefix \"{s}\""));
    }
    Ok(Addr::V6Net(ip.octets(), p))
}

/// One item of a rule: `53`, `49152-65534`, `1.2.3.4`, `10.0.0.0/8`, `a-b`,
/// `224.0.0.251:5353`, `[ff02::fb]:5353`, `fe80::/10`.
pub fn parse_item(s: &str) -> Result<Endpoint, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty item".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("missing ] in \"{s}\""))?;
        let mut addr_text = inside.to_string();
        let mut port = None;
        if let Some(p) = after.strip_prefix(':') {
            port = Some(parse_port(p)?);
        } else if let Some(pre) = after.strip_prefix('/') {
            addr_text = format!("{inside}/{pre}");
        } else if !after.is_empty() {
            return Err(format!("bad item \"{s}\""));
        }
        return Ok(Endpoint {
            addr: Some(parse_v6(&addr_text)?),
            port,
        });
    }
    if s.matches(':').count() >= 2 {
        return Ok(Endpoint {
            addr: Some(parse_v6(s)?),
            port: None,
        });
    }
    if s.contains('.') {
        if let Some((a, p)) = s.split_once(':') {
            return Ok(Endpoint {
                addr: Some(parse_v4(a)?),
                port: Some(parse_port(p)?),
            });
        }
        return Ok(Endpoint {
            addr: Some(parse_v4(s)?),
            port: None,
        });
    }
    Ok(Endpoint {
        addr: None,
        port: Some(parse_port(s)?),
    })
}

pub fn parse_list(s: &str) -> Result<Vec<Endpoint>, String> {
    let mut out = vec![];
    for item in s.split(';').map(str::trim).filter(|x| !x.is_empty()) {
        if let Some((host, _)) = split_host(item) {
            if host.contains('*') {
                return Err(format!("\"{item}\": wildcard website names aren't supported; use the exact name"));
            }
            continue; // website names are looked up when the filters are applied
        }
        out.push(parse_item(item)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------- website names in rules

/// `example.com` or `example.com:443` -> (name, port text). None for addresses and ports.
pub fn split_host(item: &str) -> Option<(String, Option<String>)> {
    let item = item.trim();
    if item.starts_with('[') || item.matches(':').count() > 1 || !item.contains('.') {
        return None;
    }
    let (host, port) = match item.split_once(':') {
        Some((h, p)) => (h, Some(p.trim().to_string())),
        None => (item, None),
    };
    if !host.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*') {
        Some((host.to_lowercase(), port))
    } else {
        None
    }
}

/// Replaces website names in a rule list with the addresses they have right now.
pub fn resolve_hosts(list: &str) -> String {
    use std::net::ToSocketAddrs;
    let mut out = vec![];
    for item in list.split(';').map(str::trim).filter(|x| !x.is_empty()) {
        match split_host(item) {
            Some((host, port)) => {
                if host.contains('*') {
                    continue;
                }
                if let Ok(addrs) = (host.as_str(), 0u16).to_socket_addrs() {
                    for a in addrs {
                        let ip = match a.ip() {
                            std::net::IpAddr::V4(v) => v.to_string(),
                            std::net::IpAddr::V6(v) => format!("[{v}]"),
                        };
                        out.push(match &port {
                            Some(p) => format!("{ip}:{p}"),
                            None => ip,
                        });
                    }
                }
            }
            None => out.push(item.to_string()),
        }
    }
    out.sort();
    out.dedup();
    out.join(";")
}

pub fn has_hosts(list: &str) -> bool {
    list.split(';').any(|i| split_host(i).is_some())
}

// ---------------------------------------------------------------- path patterns

pub fn is_pattern(path: &str) -> bool {
    path.contains('*') || path.contains('?')
}

/// Case-insensitive match with * (any run of characters) and ? (one character).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The files a path pattern matches right now (a plain path gives itself). At most 64.
pub fn expand_app(path: &str) -> Vec<String> {
    if !is_pattern(path) {
        return vec![path.to_string()];
    }
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    let mut found: Vec<PathBuf> = vec![PathBuf::from(format!("{}\\", parts[0]))];
    for (i, part) in parts.iter().enumerate().skip(1) {
        if part.is_empty() {
            continue;
        }
        let last = i == parts.len() - 1;
        let mut next = vec![];
        for dir in &found {
            if is_pattern(part) {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if wildcard_match(part, &name) && (last || e.path().is_dir()) {
                            next.push(e.path());
                        }
                    }
                }
            } else {
                let p = dir.join(part);
                if p.exists() {
                    next.push(p);
                }
            }
        }
        next.truncate(64);
        found = next;
        if found.is_empty() {
            break;
        }
    }
    let mut out: Vec<String> = found
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    // Some folders (like WindowsApps, where Store apps such as Claude live) can't be listed;
    // also try running programs and Windows' list of installed Store apps.
    for c in crate::sys::candidate_files(path) {
        if out.len() >= 64 {
            break;
        }
        if wildcard_match(path, &c) && std::path::Path::new(&c).is_file() && !out.iter().any(|o| o.eq_ignore_ascii_case(&c)) {
            out.push(c);
        }
    }
    out
}

/// Turns version numbers in a path into * so the entry keeps matching after updates:
/// `...\Claude_19.39161.1.0_x64__abc\app\claude.exe` -> `...\Claude_*_x64__abc\app\claude.exe`.
pub fn generalize_path(path: &str) -> String {
    let chars: Vec<char> = path.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let mut end = i;
            while end > start && chars[end - 1] == '.' {
                end -= 1;
            }
            let run: String = chars[start..end].iter().collect();
            if run.contains('.') {
                out.push('*');
            } else {
                out.push_str(&run);
            }
            out.extend(chars[end..i].iter());
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------- online blocklists

pub fn online_list_path(url: &str) -> PathBuf {
    let mut h: u64 = 1469598103934665603;
    for b in url.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    data_dir().join("lists").join(format!("{h:016x}.txt"))
}

/// Addresses and networks in a downloaded list (first word of each line; comments skipped).
pub fn parse_online_list(text: &str) -> Vec<Addr> {
    let mut out = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        let word = line
            .split(|c: char| c.is_whitespace() || c == ';' || c == ',' || c == '#')
            .next()
            .unwrap_or("");
        if let Ok(e) = parse_item(word) {
            if let (Some(a), None) = (e.addr, e.port) {
                if !is_private_or_too_broad(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

/// Some public lists also contain private or reserved ranges (10.x, 192.168.x, 0.0.0.0/8 …).
/// Blocking those would cut the PC off from its own network, so they are always skipped.
pub fn is_private_or_too_broad(a: &Addr) -> bool {
    const PRIVATE: [(u32, u8); 10] = [
        (0x0000_0000, 8),   // 0.0.0.0/8
        (0x0A00_0000, 8),   // 10.0.0.0/8
        (0x6440_0000, 10),  // 100.64.0.0/10
        (0x7F00_0000, 8),   // 127.0.0.0/8
        (0xA9FE_0000, 16),  // 169.254.0.0/16
        (0xAC10_0000, 12),  // 172.16.0.0/12
        (0xC000_0000, 24),  // 192.0.0.0/24
        (0xC0A8_0000, 16),  // 192.168.0.0/16
        (0xE000_0000, 3),   // 224.0.0.0/3 multicast and reserved
        (0xC612_0000, 15),  // 198.18.0.0/15
    ];
    let inside = |ip: u32| {
        PRIVATE
            .iter()
            .any(|&(net, p)| ip & (u32::MAX << (32 - p as u32)) == net)
    };
    match *a {
        Addr::V4Net(ip, prefix) => prefix < 8 || inside(ip),
        Addr::V4Range(lo, hi) => hi.wrapping_sub(lo) > 0x00FF_FFFF || inside(lo) || inside(hi),
        Addr::V6Net(b, prefix) => {
            prefix < 16 || b[0] == 0xfc || b[0] == 0xfd || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || b[0] == 0xff
                || b[..15].iter().all(|x| *x == 0)
        }
    }
}

// ---------------------------------------------------------------- website (domain) blocklists

/// Website names in a downloaded list: hosts format (`0.0.0.0 name`) or one name per line.
pub fn parse_domain_list(text: &str) -> Vec<String> {
    let mut out = vec![];
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or("");
        let name = if first.parse::<Ipv4Addr>().is_ok() || first.contains(':') {
            words.next().unwrap_or("")
        } else {
            first
        };
        let name = name.trim_end_matches('.').to_lowercase();
        let valid = name.contains('.')
            && name.parse::<Ipv4Addr>().is_err()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
            && name != "localhost"
            && name.len() <= 253;
        if valid {
            out.push(name);
        }
    }
    out
}

/// The most website names Citadel writes into the hosts file, all lists together. Windows' DNS
/// Client service re-reads the whole hosts file whenever it or the network changes, and a file of
/// a few megabytes keeps name lookups stalled for minutes while it does.
pub const HOSTS_NAME_LIMIT: usize = 30_000;

/// Chooses the names for the hosts file. Lists are taken smallest first and each one is used
/// whole or not at all, so the total never goes over `limit`. Returns the names (sorted, without
/// repeats) and the lists left out, each as (list address, names in it).
pub fn pick_within_limit(mut lists: Vec<(String, Vec<String>)>, limit: usize) -> (Vec<String>, Vec<(String, usize)>) {
    lists.sort_by_key(|(_, names)| names.len());
    let mut chosen: HashSet<String> = HashSet::new();
    let mut left_out = vec![];
    for (url, names) in lists {
        let (size, new) = {
            let unique: HashSet<&String> = names.iter().collect();
            (unique.len(), unique.iter().filter(|n| !chosen.contains(**n)).count())
        };
        if chosen.len() + new > limit {
            left_out.push((url, size));
        } else {
            chosen.extend(names);
        }
    }
    let mut out: Vec<String> = chosen.into_iter().collect();
    out.sort();
    (out, left_out)
}

/// The names to put in the hosts file from the downloaded website lists (see `pick_within_limit`),
/// and the lists that were too big to use.
pub fn domain_blocklist(urls: &[String]) -> (Vec<String>, Vec<(String, usize)>) {
    let lists = urls
        .iter()
        .filter_map(|u| {
            let text = std::fs::read_to_string(online_list_path(u)).ok()?;
            Some((u.clone(), parse_domain_list(&text)))
        })
        .collect();
    pick_within_limit(lists, HOSTS_NAME_LIMIT)
}

/// Ready-made lists of bad addresses (blocked by Citadel's filters).
pub const IP_LIST_PRESETS: [(&str, &str, &str); 6] = [
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt", "Networks run by criminals and spammers (~1 800 networks)"),
    ("abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Active botnet command servers (small, precise)"),
    ("Emerging Threats compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Hacked machines attacking others (~1 800)"),
    ("FireHOL Level 1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "Combined list of attackers and malware hosts (~4 500)"),
    ("CINS Army", "https://cinsscore.com/list/ci-badguys.txt", "Addresses with a poor reputation (~15 000)"),
    ("IPsum level 3", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", "Seen in 3+ threat lists (~20 000)"),
];

/// Countries that can be blocked as a whole: (ISO code, name). Each one is an online list of
/// that country's IPv4 ranges (ipdeny.com), downloaded and refreshed like any other list.
pub const COUNTRIES: [(&str, &str); 40] = [
    ("ar", "Argentina"), ("au", "Australia"), ("bd", "Bangladesh"), ("by", "Belarus"), ("br", "Brazil"),
    ("bg", "Bulgaria"), ("ca", "Canada"), ("cn", "China"), ("co", "Colombia"), ("eg", "Egypt"),
    ("fr", "France"), ("de", "Germany"), ("hk", "Hong Kong"), ("in", "India"), ("id", "Indonesia"),
    ("ir", "Iran"), ("iq", "Iraq"), ("il", "Israel"), ("it", "Italy"), ("jp", "Japan"),
    ("kz", "Kazakhstan"), ("mx", "Mexico"), ("nl", "Netherlands"), ("ng", "Nigeria"), ("kp", "North Korea"),
    ("pk", "Pakistan"), ("ph", "Philippines"), ("pl", "Poland"), ("ro", "Romania"), ("ru", "Russia"),
    ("sa", "Saudi Arabia"), ("sg", "Singapore"), ("kr", "South Korea"), ("es", "Spain"), ("tr", "Turkey"),
    ("ua", "Ukraine"), ("ae", "United Arab Emirates"), ("gb", "United Kingdom"), ("us", "United States"), ("vn", "Vietnam"),
];

const COUNTRY_URL: &str = "https://www.ipdeny.com/ipblocks/data/aggregated/";

/// The list address for one country.
pub fn country_url(code: &str) -> String {
    format!("{COUNTRY_URL}{code}-aggregated.zone")
}

/// The country name when `url` is one of the country lists.
pub fn country_of_url(url: &str) -> Option<&'static str> {
    let code = url.strip_prefix(COUNTRY_URL)?.strip_suffix("-aggregated.zone")?;
    COUNTRIES.iter().find(|c| c.0 == code).map(|c| c.1)
}

/// Ready-made lists of bad websites (blocked through the hosts file).
pub const DOMAIN_LIST_PRESETS: [(&str, &str, &str); 2] = [
    ("Phishing sites (malware-filter)", "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt", "Fake login and scam pages (~15 000 sites)"),
    ("Malware sites (malware-filter)", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "Sites spreading malware (~2 700 sites)"),
];

/// Everything in the downloaded online lists (from their saved copies).
pub fn online_blocklist(urls: &[String]) -> Vec<Addr> {
    let mut out = vec![];
    for u in urls {
        if let Ok(t) = std::fs::read_to_string(online_list_path(u)) {
            out.extend(parse_online_list(&t));
        }
    }
    out.truncate(200_000);
    out
}

// ---------------------------------------------------------------- settings

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Settings {
    pub block_outbound: bool,
    pub block_inbound: bool,
    pub allow_loopback: bool,
    pub allow_ipv6: bool,
    pub blocklist_spy: u8,
    pub blocklist_update: u8,
    pub blocklist_extra: u8,
    pub internal_rules_disabled: bool,
    pub permanent: bool,
    pub notifications: bool,
    pub notifications_sound: bool,
    pub notifications_fullscreen_silent: bool,
    /// Bring Citadel back from the tray / taskbar when a new app is blocked.
    pub notifications_raise: bool,
    pub notifications_timeout: u32,
    pub log_enabled: bool,
    pub log_size_kb: u32,
    /// Also list connections that Windows let through in the Packets log (off by default).
    pub log_allowed: bool,
    /// Keep the log file encrypted (Windows data protection, this account only).
    pub encrypt_log: bool,
    pub show_filenames: bool,
    pub show_search_bar: bool,
    /// Hover hints on the sidebar tabs (the round "i" in the header switches them).
    pub tab_hints: bool,
    pub always_on_top: bool,
    /// None follows the system.
    pub dark_theme: Option<bool>,
    pub confirm_exit: bool,
    pub confirm_exit_timer: bool,
    pub confirm_log_clear: bool,
    pub confirm_allow: bool,
    /// Text and layout size (1.0 = 100%).
    pub zoom: f32,
    /// Keep the saved profile encrypted (Windows data protection, this account only).
    pub encrypt_profile: bool,
    /// Quick mode: 0 normal, 1 block everything, 2 allow all outgoing, 3 learning.
    pub mode: u8,
    /// Learning mode ends at this time (Unix seconds).
    pub learning_until: Option<i64>,
    /// Only a brand-new profile has this set: the first "Enable filters" then starts with a few
    /// minutes of Learning mode, so a VPN and the other apps in use are registered.
    pub learn_first: bool,
    /// Password lock: "salt-hex:key-hex" (PBKDF2-SHA256); None = no lock.
    pub lock: Option<String>,
    /// Put Citadel's filters back if something else removes them.
    pub tamper_protection: bool,
    /// Block traffic while Windows starts, before Citadel's filters load.
    pub boottime: bool,
    /// Hide this PC from port scanners (no "closed port" replies).
    pub stealth: bool,
    /// Watch the hosts file and warn when something changes it.
    pub hosts_protect: bool,
    /// Online blocklists (addresses or networks, one per line), refreshed daily.
    pub blocklist_urls: Vec<String>,
    /// Online lists of bad websites, blocked through the hosts file, refreshed daily.
    pub domain_list_urls: Vec<String>,
    /// Closing the window keeps Citadel running in the tray.
    pub close_to_tray: bool,
    /// Ask GitHub for a newer Citadel version at start-up and every few hours.
    pub check_updates: bool,
    /// Newest version the "update available" popup has already been shown for.
    pub update_notified: String,
    /// Check programs' digital signatures and warn about unsigned or disguised ones.
    pub check_signatures: bool,
    /// Interface language code ("" = English).
    pub language: String,
}

pub const MODE_NAMES: [&str; 4] = ["Normal", "Block everything", "Allow all outgoing", "Learning"];

impl Default for Settings {
    fn default() -> Self {
        // Citadel's default settings.
        Settings {
            block_outbound: true,
            block_inbound: true,
            allow_loopback: true,
            allow_ipv6: true,
            blocklist_spy: 2,
            blocklist_update: 0,
            blocklist_extra: 0,
            internal_rules_disabled: false,
            permanent: true,
            notifications: true,
            notifications_sound: true,
            notifications_fullscreen_silent: true,
            notifications_raise: true,
            notifications_timeout: 60,
            log_enabled: false,
            log_size_kb: 1024,
            log_allowed: false,
            encrypt_log: true,
            show_filenames: true,
            show_search_bar: true,
            tab_hints: false,
            always_on_top: false,
            dark_theme: Some(true),
            confirm_exit: true,
            confirm_exit_timer: true,
            confirm_log_clear: true,
            confirm_allow: false,
            zoom: 1.15,
            encrypt_profile: true,
            mode: 0,
            learning_until: None,
            learn_first: false,
            lock: None,
            tamper_protection: true,
            boottime: false,
            stealth: false,
            hosts_protect: false,
            blocklist_urls: vec![],
            domain_list_urls: vec![],
            close_to_tray: true,
            check_updates: true,
            update_notified: String::new(),
            check_signatures: true,
            language: String::new(),
        }
    }
}

impl Settings {
    pub fn block_state(&self, g: BlockGroup) -> u8 {
        match g {
            BlockGroup::Spy => self.blocklist_spy,
            BlockGroup::Update => self.blocklist_update,
            BlockGroup::Extra => self.blocklist_extra,
        }
    }
    pub fn set_block_state(&mut self, g: BlockGroup, v: u8) {
        match g {
            BlockGroup::Spy => self.blocklist_spy = v,
            BlockGroup::Update => self.blocklist_update = v,
            BlockGroup::Extra => self.blocklist_extra = v,
        }
    }
}

// ---------------------------------------------------------------- profile

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(default)]
pub struct Profile {
    pub apps: Vec<AppEntry>,
    pub user_rules: Vec<Rule>,
    /// Enabled state of system rules changed by the person, by name.
    pub system_rules: BTreeMap<String, bool>,
    /// Extra apps the person added to a system rule, by rule name.
    pub system_rule_apps: BTreeMap<String, Vec<String>>,
    pub settings: Settings,
    pub initialized: bool,
    /// Last known filter state, for when Windows won't report it (no admin rights).
    pub filters_on: bool,
    /// Hosts-file protection: fingerprint and copy of the approved hosts file.
    pub hosts_hash: Option<String>,
    pub hosts_backup: Option<String>,
}

pub fn data_dir() -> PathBuf {
    // Portable mode: a "citadel.ini" next to the program keeps everything beside it.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("citadel.ini").exists() || dir.join("bulwark.ini").exists() {
                return dir.to_path_buf();
            }
        }
    }
    dirs::config_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("Citadel")
}

pub fn profile_path() -> PathBuf {
    let path = data_dir().join("profile.json");
    // The app was called Bulwark before: bring its settings across the first time.
    if !path.exists() {
        if let Some(old) = dirs::config_dir().map(|d| d.join("Bulwark").join("profile.json")) {
            if old.exists() {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                let _ = std::fs::copy(&old, &path);
            }
        }
    }
    path
}

pub fn log_path() -> PathBuf {
    data_dir().join("citadel.log")
}

/// The encrypted profile (used when "Encrypt the saved profile" is on, the default).
pub fn encrypted_profile_path() -> PathBuf {
    data_dir().join("profile.dat")
}

/// First bytes of an encrypted profile, so Citadel knows how to read it.
const ENCRYPTED_MAGIC: &[u8] = b"CITADEL-DPAPI-1\n";

/// Reads the profile: the encrypted one first, then a readable one (older versions, or encryption off).
fn read_profile() -> Option<Profile> {
    let enc = encrypted_profile_path();
    if let Ok(bytes) = std::fs::read(&enc) {
        let plain = bytes
            .strip_prefix(ENCRYPTED_MAGIC)
            .and_then(crate::sys::unprotect)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| serde_json::from_str::<Profile>(&t).ok());
        if plain.is_some() {
            return plain;
        }
        // Encrypted by another Windows account or PC, or damaged: keep it aside, never overwrite it.
        let _ = std::fs::rename(&enc, enc.with_extension(format!("dat.unreadable-{}", now())));
    }
    std::fs::read_to_string(profile_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
}

/// Writes `bytes` to `path` safely (a half-written file never replaces a good one).
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

/// Is this one of Citadel's own old builds from before it was renamed?
fn is_old_build(path: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    name.starts_with("bulwark") && name.ends_with(".exe")
}

impl Profile {
    pub fn load() -> Profile {
        let mut p: Profile = read_profile().unwrap_or_default();
        if !p.initialized {
            p.first_run();
        }
        // Citadel itself always keeps network access (also after a rename or move).
        if let Ok(exe) = std::env::current_exe() {
            let me = exe.to_string_lossy().to_string();
            // Old copies from before the rename (bulwark*.exe), and Citadel's own entries from
            // other folders it was started from, are removed from the list.
            p.apps.retain(|a| {
                let own_elsewhere = a.undeletable
                    && a.path.rsplit(['\\', '/']).next().is_some_and(|n| n.eq_ignore_ascii_case("citadel.exe"))
                    && !a.path.eq_ignore_ascii_case(&me);
                !is_old_build(&a.path) && !own_elsewhere
            });
            let i = p.add_app(&me);
            p.apps[i].enabled = true;
            p.apps[i].undeletable = true;
        }
        p
    }

    fn first_run(&mut self) {
        self.initialized = true;
        self.settings.learn_first = true;
        let (system, presets) = builtin_rules();
        // Citadel itself is always allowed and can't be deleted.
        if let Ok(exe) = std::env::current_exe() {
            let mut me = AppEntry::new(&exe.to_string_lossy());
            me.enabled = true;
            me.undeletable = true;
            self.apps.push(me);
        }
        // Apps the system rules need are listed and protected.
        let mut seen: Vec<String> = self.apps.iter().map(|a| a.path.to_lowercase()).collect();
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let mut extras: Vec<String> = system.iter().flat_map(|r| r.apps.clone()).collect();
        extras.push("System".into());
        extras.push(format!("{sysroot}\\system32\\svchost.exe"));
        for path in extras {
            if seen.contains(&path.to_lowercase()) {
                continue;
            }
            seen.push(path.to_lowercase());
            let mut e = AppEntry::new(&path);
            e.undeletable = true;
            self.apps.push(e);
        }
        self.user_rules = presets;
    }

    /// Saves the profile, encrypted unless the person turned that off. Only one form is kept.
    pub fn save(&self) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        let plain = data_dir().join("profile.json");
        let enc = encrypted_profile_path();
        if self.settings.encrypt_profile {
            let sealed = crate::sys::protect(text.as_bytes())
                .ok_or_else(|| std::io::Error::other("Windows couldn't encrypt the profile"))?;
            let mut bytes = ENCRYPTED_MAGIC.to_vec();
            bytes.extend_from_slice(&sealed);
            write_atomic(&enc, &bytes)?;
            // Don't leave a readable copy behind (also the one from before the rename to Citadel).
            if plain.exists() {
                let _ = std::fs::remove_file(&plain);
            }
            if let Some(old) = dirs::config_dir().map(|d| d.join("Bulwark").join("profile.json")) {
                if old.exists() && old != plain {
                    let _ = std::fs::remove_file(old);
                }
            }
        } else {
            write_atomic(&plain, text.as_bytes())?;
            if enc.exists() {
                let _ = std::fs::remove_file(&enc);
            }
        }
        Ok(())
    }

    /// The profile as readable text (for Export).
    pub fn to_readable(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn find_app(&self, path: &str) -> Option<usize> {
        self.apps.iter().position(|a| a.path.eq_ignore_ascii_case(path))
    }

    /// The entry for a running program: its own, or a pattern that matches it.
    pub fn find_app_for(&self, path: &str) -> Option<usize> {
        self.find_app(path)
            .or_else(|| self.apps.iter().position(|a| a.is_pattern() && wildcard_match(&a.path, path)))
    }

    pub fn add_app(&mut self, path: &str) -> usize {
        if let Some(i) = self.find_app(path) {
            return i;
        }
        self.apps.push(AppEntry::new(path));
        self.apps.len() - 1
    }

    /// Learning mode: allow the programs that are talking to the internet now. A program that is
    /// already in the list keeps the state it has, so one that was blocked stays blocked until
    /// the person allows it. Returns how many new programs were added (and allowed).
    pub fn learn_paths(&mut self, paths: &[String]) -> usize {
        let mut added = 0;
        for p in paths {
            if self.find_app_for(p).is_none() {
                let i = self.add_app(p);
                self.apps[i].enabled = true;
                added += 1;
            }
        }
        added
    }

    /// The system rules with the person's changes applied.
    pub fn system_rules(&self) -> Vec<Rule> {
        let (mut system, _) = builtin_rules();
        for r in system.iter_mut() {
            if let Some(&on) = self.system_rules.get(&r.name) {
                r.enabled = on;
            }
            if let Some(extra) = self.system_rule_apps.get(&r.name) {
                for a in extra {
                    if !r.apps.iter().any(|x| x.eq_ignore_ascii_case(a)) {
                        r.apps.push(a.clone());
                    }
                }
            }
        }
        system
    }

    /// Is this app allowed right now (checked, and its timer not run out)?
    pub fn app_allowed(&self, a: &AppEntry) -> bool {
        a.enabled && a.timer_end.map(|t| t > now()).unwrap_or(true)
    }

    /// Rules (system and user) that name this app.
    pub fn rules_for_app(&self, path: &str) -> Vec<String> {
        let mut out = vec![];
        for r in self.system_rules().iter().chain(self.user_rules.iter()) {
            if r.enabled && r.apps.iter().any(|a| a.eq_ignore_ascii_case(path)) {
                out.push(r.name.clone());
            }
        }
        out
    }

    /// One plain line per enabled rule naming this app: what it allows or blocks, and where.
    pub fn rule_lines_for_app(&self, path: &str) -> Vec<String> {
        let mut out = vec![];
        for r in self.system_rules().iter().chain(self.user_rules.iter()) {
            if r.enabled && r.apps.iter().any(|a| a.eq_ignore_ascii_case(path)) {
                let what = if r.block { "Blocks" } else { "Allows" };
                let to = if r.remote.trim().is_empty() { "any address".to_string() } else { r.remote.trim().to_string() };
                out.push(format!("{}: {what} {to}", r.name));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_items() {
        assert_eq!(parse_item("53").unwrap().port, Some((53, 53)));
        assert_eq!(parse_item("49152-65534").unwrap().port, Some((49152, 65534)));
        let e = parse_item("224.0.0.251:5353").unwrap();
        assert_eq!(e.port, Some((5353, 5353)));
        assert!(matches!(e.addr, Some(Addr::V4Net(_, 32))));
        let e = parse_item("[ff02::fb]:5353").unwrap();
        assert!(e.addr.unwrap().is_v6());
        assert!(matches!(parse_item("10.0.0.0/8").unwrap().addr, Some(Addr::V4Net(_, 8))));
        assert!(matches!(
            parse_item("40.90.23.0-40.90.23.255").unwrap().addr,
            Some(Addr::V4Range(..))
        ));
        assert!(parse_item("fe80::/10").unwrap().addr.unwrap().is_v6());
        assert!(parse_item("hello").is_err());
    }

    #[test]
    fn path_patterns() {
        assert!(wildcard_match(r"C:\Apps\Claude_*\app\claude.exe", r"c:\apps\Claude_19.4.0_x64__abc\APP\claude.exe"));
        assert!(!wildcard_match(r"C:\Apps\Claude_*\app\claude.exe", r"C:\Apps\Other\app\claude.exe"));
        assert!(wildcard_match("a?c", "abc"));
        assert_eq!(
            generalize_path(r"C:\Program Files\WindowsApps\Claude_19.39161.1.0_x64__pzs8\app\claude.exe"),
            r"C:\Program Files\WindowsApps\Claude_*_x64__pzs8\app\claude.exe"
        );
        assert_eq!(generalize_path(r"C:\Windows\system32\svchost.exe"), r"C:\Windows\system32\svchost.exe");
        // A pattern that matches existing files expands to them.
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let found = expand_app(&format!("{root}\\System3?\\svchost.exe"));
        assert!(found.iter().any(|f| f.to_lowercase().ends_with("system32\\svchost.exe")));
    }

    /// Shows what the Claude pattern matches on this PC: `cargo test claude_pattern -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn claude_pattern_on_this_pc() {
        let pattern = r"C:\Program Files\WindowsApps\Claude_*_x64__pzs8sxrjxfjjc\app\claude.exe";
        let found = expand_app(pattern);
        println!("{pattern}\n  matches: {found:#?}");
        assert!(!found.is_empty());
    }

    #[test]
    fn website_names_and_online_lists() {
        assert_eq!(split_host("example.com:443"), Some(("example.com".into(), Some("443".into()))));
        assert_eq!(split_host("1.2.3.4"), None);
        assert_eq!(split_host("10.0.0.0/8"), None);
        assert_eq!(split_host("[ff02::fb]:5353"), None);
        assert_eq!(split_host("443"), None);
        assert!(parse_list("example.com;443").is_ok());
        assert!(parse_list("*.example.com").is_err());
        let text = "# comment\n1.2.3.4 ; spam\n10.0.0.0/8\nnot-an-address\n5.6.7.8,foo\n";
        // 10.0.0.0/8 is a private range and is always skipped.
        assert_eq!(parse_online_list(text).len(), 2);
    }

    /// Diagnostic: how an app is stored and what Citadel would filter for it.
    /// `cargo test diagnose_app -- --ignored --nocapture` (set CITADEL_APP=brave).
    #[test]
    #[ignore]
    fn diagnose_app() {
        let needle = std::env::var("CITADEL_APP").unwrap_or_else(|_| "brave".into()).to_lowercase();
        let p = Profile::load();
        println!("mode={} filters_on={} block_out={}", p.settings.mode, p.filters_on, p.settings.block_outbound);
        for a in p.apps.iter().filter(|a| a.path.to_lowercase().contains(&needle)) {
            println!(
                "path={:?}\n  enabled={} timer_end={:?} now={} allowed_now={} lan_only={} pattern={} exists={} matches={:?}",
                a.path,
                a.enabled,
                a.timer_end,
                now(),
                p.app_allowed(a),
                a.lan_only,
                a.is_pattern(),
                std::path::Path::new(&a.path).exists(),
                expand_app(&a.path)
            );
        }
        let running: Vec<String> = crate::sys::running_paths().into_iter().filter(|r| r.to_lowercase().contains(&needle)).collect();
        println!("running: {running:#?}");
        let plan = crate::plan::build(&p);
        let n = plan
            .iter()
            .filter(|f| f.conds.iter().any(|c| matches!(c, crate::plan::Cond::App(crate::plan::Who::File(x)) if x.to_lowercase().contains(&needle))))
            .count();
        println!("filters naming it: {n}");
        println!("settings: mode={} block_out={} block_in={} loopback={}", p.settings.mode, p.settings.block_outbound, p.settings.block_inbound, p.settings.allow_loopback);
        for r in p.user_rules.iter().filter(|r| r.enabled) {
            println!("user rule ON: {:?} block={} dir={:?} remote={:?} local={:?} proto={} apps={:?}", r.name, r.block, r.dir, r.remote, r.local, r.protocol, r.apps);
        }
        // Allow filters on outbound layers that name no app = they let EVERY app through.
        for f in plan.iter().filter(|f| !f.block && f.layer.outbound()) {
            let has_app = f.conds.iter().any(|c| matches!(c, crate::plan::Cond::App(_)));
            if !has_app && f.name != "Allow loopback" && f.name != "Allow local network" {
                println!("ALLOWS EVERY APP: {} (weight {}, {} conditions)", f.name, f.weight, f.conds.len());
            }
        }
    }

    #[test]
    fn threat_lists_parse_safely() {
        // FireHOL-style list with private ranges: those are skipped, public ones kept.
        let ips = parse_online_list("0.0.0.0/8\n10.0.0.0/8\n192.168.0.0/16\n1.10.16.0/20 ; SBL1\n5.6.7.8\n");
        assert_eq!(ips.len(), 2);
        let sites = parse_domain_list(
            "# hosts\n0.0.0.0 bad.example.com\n127.0.0.1 phish.test.net # x\nscam-site.org\n0.0.0.0 localhost\n! adblock\n1.2.3.4\n",
        );
        assert_eq!(sites, vec!["bad.example.com", "phish.test.net", "scam-site.org"]);
    }

    #[test]
    fn hosts_limit_keeps_small_lists_and_drops_the_big_one() {
        let names = |p: &str, n: usize| (0..n).map(|i| format!("{p}{i}.example.com")).collect::<Vec<_>>();
        // Order must not matter: the big list is added first here.
        let lists = vec![
            ("big".to_string(), names("b", 40)),
            ("small".to_string(), names("s", 10)),
            ("mid".to_string(), names("m", 20)),
        ];
        let (out, left) = pick_within_limit(lists, 35);
        assert_eq!(out.len(), 30, "small + mid fit, big does not");
        assert_eq!(left, vec![("big".to_string(), 40)]);
        assert!(out.windows(2).all(|w| w[0] < w[1]), "sorted, no repeats");
    }

    #[test]
    fn hosts_limit_counts_repeats_once_and_never_cuts_a_list_in_half() {
        let a: Vec<String> = (0..8).map(|i| format!("x{i}.test.net")).collect();
        // b repeats a's names, so together they are still only 8 + 2 = 10 distinct names.
        let mut b = a.clone();
        b.extend((0..2).map(|i| format!("y{i}.test.net")));
        let (out, left) = pick_within_limit(vec![("a".into(), a.clone()), ("b".into(), b)], 10);
        assert_eq!(out.len(), 10);
        assert!(left.is_empty());
        // 3 + 8 is one name too many: the larger list is left out whole, not trimmed to fit.
        let (out, left) = pick_within_limit(vec![("a".into(), a.clone()), ("c".into(), (0..3).map(|i| format!("z{i}.test.net")).collect())], 10);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|n| n.starts_with('z')));
        assert_eq!(left, vec![("a".to_string(), 8)]);
        assert_eq!(pick_within_limit(vec![], 10), (vec![], vec![]));
    }

    /// Downloads every recommended list: `cargo test recommended_lists -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn recommended_lists_download() {
        for (name, url, _) in IP_LIST_PRESETS.iter().chain(DOMAIN_LIST_PRESETS.iter()) {
            let out = std::process::Command::new("curl.exe").args(["-sSfL", "--max-time", "60", url]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let n = if DOMAIN_LIST_PRESETS.iter().any(|d| d.1 == *url) {
                parse_domain_list(&text).len()
            } else {
                parse_online_list(&text).len()
            };
            println!("{n:>7}  {name}");
            assert!(n > 0, "{name} gave nothing");
        }
    }

    #[test]
    fn profile_encryption_round_trip() {
        let secret = br#"{"apps":[{"path":"C:\\Users\\me\\secret.exe"}]}"#;
        let sealed = crate::sys::protect(secret).expect("encrypt");
        assert!(!sealed.windows(9).any(|w| w == b"secret.ex"), "plain text must not show");
        assert_eq!(crate::sys::unprotect(&sealed).expect("decrypt"), secret.to_vec());
        assert!(crate::sys::unprotect(b"not encrypted").is_none());
    }

    #[test]
    fn password_export_round_trip() {
        let data = br#"{"apps":[{"path":"C:\\Users\\me\\secret.exe"}]}"#;
        let sealed = crate::sys::seal_with_password(data, "correct horse").expect("seal");
        assert!(sealed.starts_with(crate::sys::EXPORT_MAGIC));
        assert!(!sealed.windows(9).any(|w| w == b"secret.ex"), "plain text must not show");
        assert_eq!(crate::sys::open_with_password(&sealed, "correct horse").expect("open"), data.to_vec());
        assert!(crate::sys::open_with_password(&sealed, "wrong").is_none());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(crate::sys::open_with_password(&tampered, "correct horse").is_none());
    }

    #[test]
    fn country_lists() {
        for (code, name) in COUNTRIES.iter() {
            assert_eq!(country_of_url(&country_url(code)), Some(*name));
        }
        assert_eq!(country_of_url("https://example.com/x.txt"), None);
        let l = parse_online_list("1.0.1.0/24\n10.0.0.0/8\n");
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn learning_adds_new_apps_but_leaves_blocked_ones_alone() {
        let mut p = Profile::default();
        p.apps.push(AppEntry::new("C:\\x\\blocked.exe"));
        p.apps.push(AppEntry { enabled: true, ..AppEntry::new("C:\\x\\ok.exe") });
        let seen: Vec<String> = ["C:\\x\\Blocked.exe", "C:\\x\\ok.exe", "C:\\x\\new.exe", "C:\\x\\new.exe"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(p.learn_paths(&seen), 1, "only the program that was not in the list is new");
        assert!(!p.apps[p.find_app("C:\\x\\blocked.exe").unwrap()].enabled, "a blocked program stays blocked");
        assert!(p.apps[p.find_app("C:\\x\\ok.exe").unwrap()].enabled);
        assert!(p.apps[p.find_app("C:\\x\\new.exe").unwrap()].enabled, "a new program is allowed");
        assert_eq!(p.apps.len(), 3);
        assert_eq!(p.learn_paths(&seen), 0, "a second look adds nothing");
    }

    #[test]
    fn first_start_offers_learning_but_older_profiles_do_not() {
        let mut p = Profile::default();
        p.first_run();
        assert!(p.settings.learn_first);
        // A profile saved by an older Citadel has no such field: nothing is offered.
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert!(!s.learn_first);
    }

    #[test]
    fn builtin_data_loads() {
        let (sys, presets) = builtin_rules();
        assert!(sys.len() >= 26);
        assert_eq!(presets.len(), 9);
        for r in sys.iter().chain(presets.iter()) {
            parse_list(&r.remote).unwrap();
            parse_list(&r.local).unwrap();
        }
        let bl = blocklist();
        assert_eq!(bl.len(), 1505);
        for b in &bl {
            parse_item(&b.address).unwrap();
        }
    }
}
