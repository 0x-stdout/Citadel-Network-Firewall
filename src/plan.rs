// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Turns the profile into a list of filters (platform independent).
//! Weights and order come from MECHANICS.md.

use crate::model::{self, Addr, AppKind, Endpoint, Profile, Rule};

pub const W_LOOPBACK: u8 = 14;
pub const W_IPV6_BLOCK: u8 = 14;
pub const W_BLOCKLIST: u8 = 13;
pub const W_RULE_BLOCK: u8 = 12;
pub const W_RULE_ALLOW: u8 = 11;
pub const W_RULE_SYSTEM: u8 = 10;
pub const W_APP: u8 = 9;
pub const W_CATCH_ALL: u8 = 8;

/// Special and private ranges allowed by "Allow loopback connections".
pub const LOOPBACK_V4: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "255.255.255.255/32",
];
/// Private / local network ranges for apps restricted to the local network.
pub const LAN_V4: [&str; 6] = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"];
pub const LAN_V6: [&str; 4] = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];
pub const W_IMPORTANT: u8 = 15;

/// Filters that need special handling in the filtering engine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Special {
    /// Start-up protection: block until Citadel's filters load (boot-time filter).
    BootBlock(Layer),
    /// Start-up protection: still allow this computer to talk to itself.
    BootLoopback(Layer),
    /// Port-scan protection: no "port unreachable" replies (UDP scans).
    IcmpError { v6: bool },
    /// Port-scan protection: silently drop instead of answering closed TCP ports.
    SilentDrop { v6: bool },
}

pub fn special(profile: &Profile) -> Vec<Special> {
    let s = &profile.settings;
    let mut out = vec![];
    let all = [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvV4, Layer::RecvV6];
    if s.boottime {
        for l in all {
            out.push(Special::BootLoopback(l));
            out.push(Special::BootBlock(l));
        }
    }
    if s.stealth {
        out.extend([
            Special::IcmpError { v6: false },
            Special::IcmpError { v6: true },
            Special::SilentDrop { v6: false },
            Special::SilentDrop { v6: true },
        ]);
    }
    out
}

pub const LOOPBACK_V6: [&str; 6] = [
    "::/128",
    "::1/128",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

#[derive(Clone, Debug, PartialEq)]
pub enum Who {
    File(String),
    Service(String),
    Uwp(String),
    System,
}

impl Who {
    pub fn of(path: &str) -> Who {
        match model::app_kind(path) {
            AppKind::File => Who::File(path.to_string()),
            AppKind::Service => Who::Service(path.to_string()),
            AppKind::Uwp => Who::Uwp(path.to_string()),
            AppKind::System => Who::System,
        }
    }
    /// Like `of`, but a path pattern becomes every file it matches right now.
    pub fn all(path: &str) -> Vec<Who> {
        if model::is_pattern(path) {
            model::expand_app(path).into_iter().map(Who::File).collect()
        } else {
            vec![Who::of(path)]
        }
    }
    /// Which WFP condition field it uses (conditions on the same field are "any of").
    fn field(&self) -> u8 {
        match self {
            Who::File(_) | Who::System => 0,
            Who::Service(_) => 1,
            Who::Uwp(_) => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    App(Who),
    Remote(Addr),
    Local(Addr),
    RemotePort(u16, u16),
    LocalPort(u16, u16),
    Protocol(u8),
    Loopback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvV4,
    RecvV6,
}

impl Layer {
    pub fn v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::RecvV6)
    }
    pub fn outbound(self) -> bool {
        matches!(self, Layer::ConnectV4 | Layer::ConnectV6)
    }
}

#[derive(Clone, Debug)]
pub struct FilterSpec {
    pub name: String,
    pub layer: Layer,
    pub block: bool,
    pub weight: u8,
    pub conds: Vec<Cond>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fam {
    Any,
    V4,
    V6,
}

fn merge(a: Fam, b: Fam) -> Option<Fam> {
    match (a, b) {
        (Fam::Any, x) | (x, Fam::Any) => Some(x),
        (x, y) if x == y => Some(x),
        _ => None,
    }
}

/// A group of conditions that together describe one side of a rule.
#[derive(Clone, Debug)]
struct Atom {
    fam: Fam,
    conds: Vec<Cond>,
}

fn atoms(items: &[Endpoint], remote: bool) -> Vec<Atom> {
    let mut addr4 = vec![];
    let mut addr6 = vec![];
    let mut ports = vec![];
    let mut out = vec![];
    for e in items {
        let addr_cond = |a: Addr| if remote { Cond::Remote(a) } else { Cond::Local(a) };
        let port_cond = |(x, y): (u16, u16)| {
            if remote {
                Cond::RemotePort(x, y)
            } else {
                Cond::LocalPort(x, y)
            }
        };
        match (e.addr, e.port) {
            (Some(a), None) => {
                if a.is_v6() {
                    addr6.push(addr_cond(a))
                } else {
                    addr4.push(addr_cond(a))
                }
            }
            (None, Some(p)) => ports.push(port_cond(p)),
            (Some(a), Some(p)) => out.push(Atom {
                fam: if a.is_v6() { Fam::V6 } else { Fam::V4 },
                conds: vec![addr_cond(a), port_cond(p)],
            }),
            (None, None) => {}
        }
    }
    if !addr4.is_empty() {
        out.push(Atom { fam: Fam::V4, conds: addr4 });
    }
    if !addr6.is_empty() {
        out.push(Atom { fam: Fam::V6, conds: addr6 });
    }
    if !ports.is_empty() {
        out.push(Atom { fam: Fam::Any, conds: ports });
    }
    out
}

fn layers(out: bool, inb: bool, fam: Fam) -> Vec<Layer> {
    let mut v = vec![];
    if out {
        if fam != Fam::V6 {
            v.push(Layer::ConnectV4);
        }
        if fam != Fam::V4 {
            v.push(Layer::ConnectV6);
        }
    }
    if inb {
        if fam != Fam::V6 {
            v.push(Layer::RecvV4);
        }
        if fam != Fam::V4 {
            v.push(Layer::RecvV6);
        }
    }
    v
}

fn parse(s: &str) -> Vec<Endpoint> {
    model::parse_list(s).unwrap_or_default()
}

/// Filters for one rule. Rules naming apps never turn into "every app".
pub fn rule_filters(rule: &Rule, label: &str) -> Vec<FilterSpec> {
    let mut out = vec![];
    // "Allow every app to go anywhere" would switch the firewall off: never applied.
    if rule.allows_everything() {
        return out;
    }
    let mut apps: Vec<Who> = rule.apps.iter().flat_map(|a| Who::all(a)).collect();
    // A rule for apps whose patterns match nothing must never widen to every app.
    if !rule.apps.is_empty() && apps.is_empty() {
        return out;
    }
    if rule.services {
        // Estimated: service rules cover the service host and the kernel.
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        apps.push(Who::File(format!("{sysroot}\\system32\\svchost.exe")));
        apps.push(Who::System);
    }
    let mut groups: Vec<Vec<Cond>> = vec![];
    for field in 0..3u8 {
        let g: Vec<Cond> = apps
            .iter()
            .filter(|w| w.field() == field)
            .cloned()
            .map(Cond::App)
            .collect();
        if !g.is_empty() {
            groups.push(g);
        }
    }
    if groups.is_empty() {
        groups.push(vec![]); // every app
    }

    // Website names are looked up now; a rule whose names give no address is skipped,
    // never widened to "any address".
    let remote_text = if model::has_hosts(&rule.remote) {
        let r = model::resolve_hosts(&rule.remote);
        if r.is_empty() {
            return out;
        }
        r
    } else {
        rule.remote.clone()
    };
    let remote = parse(&remote_text);
    let local = parse(&rule.local);
    let mut ra = atoms(&remote, true);
    let mut la = atoms(&local, false);
    if ra.is_empty() {
        ra.push(Atom { fam: Fam::Any, conds: vec![] });
    }
    if la.is_empty() {
        la.push(Atom { fam: Fam::Any, conds: vec![] });
    }
    let rule_fam = match rule.family {
        4 => Fam::V4,
        6 => Fam::V6,
        _ => Fam::Any,
    };
    let weight = if rule.builtin {
        W_RULE_SYSTEM
    } else if rule.block {
        W_RULE_BLOCK
    } else {
        W_RULE_ALLOW
    };
    for r in &ra {
        for l in &la {
            let Some(fam) = merge(r.fam, l.fam).and_then(|f| merge(f, rule_fam)) else {
                continue;
            };
            for layer in layers(rule.dir.outbound(), rule.dir.inbound(), fam) {
                for g in &groups {
                    let mut conds = g.clone();
                    conds.extend(r.conds.iter().cloned());
                    conds.extend(l.conds.iter().cloned());
                    if rule.protocol != 0 {
                        conds.push(Cond::Protocol(rule.protocol));
                    }
                    out.push(FilterSpec {
                        name: format!("{label}: {}", rule.name),
                        layer,
                        block: rule.block,
                        weight,
                        conds,
                    });
                }
            }
        }
    }
    out
}

/// Every filter Citadel installs for this profile, strongest first.
pub fn build(profile: &Profile) -> Vec<FilterSpec> {
    let s = &profile.settings;
    let mut out = vec![];
    let all = [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvV4, Layer::RecvV6];

    if s.allow_loopback {
        for layer in all {
            out.push(FilterSpec {
                name: "Allow loopback".into(),
                layer,
                block: false,
                weight: W_LOOPBACK,
                conds: vec![Cond::Loopback],
            });
            let list: Vec<&str> = if layer.v6() {
                LOOPBACK_V6.to_vec()
            } else {
                LOOPBACK_V4.to_vec()
            };
            let conds = list
                .iter()
                .filter_map(|t| model::parse_item(t).ok())
                .filter_map(|e| e.addr)
                .map(Cond::Remote)
                .collect();
            out.push(FilterSpec {
                name: "Allow local network".into(),
                layer,
                block: false,
                weight: W_LOOPBACK,
                conds,
            });
        }
    }

    // Quick mode "Block everything": only this computer (and the local network if allowed).
    if s.mode == 1 {
        for layer in all {
            out.push(FilterSpec {
                name: "Block everything (quick mode)".into(),
                layer,
                block: true,
                weight: W_IMPORTANT - 1,
                conds: vec![],
            });
        }
        for f in out.iter_mut().filter(|f| !f.block) {
            f.weight = W_IMPORTANT;
        }
        return out;
    }

    if !s.allow_ipv6 {
        for layer in [Layer::ConnectV6, Layer::RecvV6] {
            out.push(FilterSpec {
                name: "Block IPv6".into(),
                layer,
                block: true,
                weight: W_IPV6_BLOCK,
                conds: vec![],
            });
        }
    }

    // Blocklist: outbound only, chunked so no filter gets too many conditions.
    let list = model::blocklist();
    for g in model::BlockGroup::ALL {
        let state = s.block_state(g);
        if state == 0 {
            continue;
        }
        let addrs: Vec<Cond> = list
            .iter()
            .filter(|e| e.group == g)
            .filter_map(|e| model::parse_item(&e.address).ok())
            .filter_map(|e| e.addr)
            .filter(|a| !a.is_v6())
            .map(Cond::Remote)
            .collect();
        for (i, chunk) in addrs.chunks(128).enumerate() {
            out.push(FilterSpec {
                name: format!("Blocklist: {} #{}", g.label(), i + 1),
                layer: Layer::ConnectV4,
                block: state == 2,
                weight: W_BLOCKLIST,
                conds: chunk.to_vec(),
            });
        }
    }

    // Online blocklists (downloaded copies), outbound, IPv4 and IPv6.
    let online = model::online_blocklist(&s.blocklist_urls);
    for (v6, layer) in [(false, Layer::ConnectV4), (true, Layer::ConnectV6)] {
        let addrs: Vec<Cond> = online.iter().filter(|a| a.is_v6() == v6).map(|a| Cond::Remote(*a)).collect();
        for (i, chunk) in addrs.chunks(128).enumerate() {
            out.push(FilterSpec {
                name: format!("Online blocklist #{}", i + 1),
                layer,
                block: true,
                weight: W_BLOCKLIST,
                conds: chunk.to_vec(),
            });
        }
    }

    if !s.internal_rules_disabled {
        for r in profile.system_rules().iter().filter(|r| r.enabled) {
            out.extend(rule_filters(r, "System rule"));
        }
    }
    for r in profile.user_rules.iter().filter(|r| r.enabled) {
        out.extend(rule_filters(r, "User rule"));
    }

    // Allowed apps: outbound only (wfp.c app filter uses the default outbound direction).
    // Apps marked "local network only" get the private ranges, nothing else.
    let mut groups: [Vec<Cond>; 3] = [vec![], vec![], vec![]];
    let mut lan: [Vec<Cond>; 3] = [vec![], vec![], vec![]];
    for a in profile.apps.iter().filter(|a| profile.app_allowed(a)) {
        for w in Who::all(&a.path) {
            let f = w.field() as usize;
            if a.lan_only {
                lan[f].push(Cond::App(w));
            } else {
                groups[f].push(Cond::App(w));
            }
        }
    }
    for g in groups.iter().filter(|g| !g.is_empty()) {
        for chunk in g.chunks(64) {
            for layer in [Layer::ConnectV4, Layer::ConnectV6] {
                out.push(FilterSpec {
                    name: "Allowed apps".into(),
                    layer,
                    block: false,
                    weight: W_APP,
                    conds: chunk.to_vec(),
                });
            }
        }
    }
    for g in lan.iter().filter(|g| !g.is_empty()) {
        for chunk in g.chunks(64) {
            for layer in [Layer::ConnectV4, Layer::ConnectV6] {
                let ranges: Vec<&str> = if layer.v6() { LAN_V6.to_vec() } else { LAN_V4.to_vec() };
                let mut conds = chunk.to_vec();
                conds.extend(
                    ranges
                        .iter()
                        .filter_map(|t| model::parse_item(t).ok())
                        .filter_map(|e| e.addr)
                        .map(Cond::Remote),
                );
                out.push(FilterSpec {
                    name: "Local network only apps".into(),
                    layer,
                    block: false,
                    weight: W_APP,
                    conds,
                });
            }
        }
    }

    // Learning drops the outbound catch-all, so a program that was blocked would slip out (and
    // used to be allowed by Learning). Each one gets a block of its own, at the weight of the
    // allow filters: it behaves as it does in Normal mode, and a rule that names it still applies.
    if s.mode == 3 && s.block_outbound {
        let allowed: Vec<Who> = profile
            .apps
            .iter()
            .filter(|a| profile.app_allowed(a))
            .flat_map(|a| Who::all(&a.path))
            .collect();
        let mut held: [Vec<Cond>; 3] = [vec![], vec![], vec![]];
        for a in profile.apps.iter().filter(|a| !profile.app_allowed(a)) {
            for w in Who::all(&a.path) {
                if !allowed.contains(&w) {
                    held[w.field() as usize].push(Cond::App(w));
                }
            }
        }
        for g in held.iter().filter(|g| !g.is_empty()) {
            for chunk in g.chunks(64) {
                for layer in [Layer::ConnectV4, Layer::ConnectV6] {
                    out.push(FilterSpec {
                        name: "Blocked apps (Learning)".into(),
                        layer,
                        block: true,
                        weight: W_APP,
                        conds: chunk.to_vec(),
                    });
                }
            }
        }
    }

    // Quick modes "Allow all outgoing" and "Learning" drop the outbound catch-all.
    if s.block_outbound && s.mode == 0 {
        for layer in [Layer::ConnectV4, Layer::ConnectV6] {
            out.push(FilterSpec {
                name: "Block outbound connections".into(),
                layer,
                block: true,
                weight: W_CATCH_ALL,
                conds: vec![],
            });
        }
    }
    if s.block_inbound {
        for layer in [Layer::RecvV4, Layer::RecvV6] {
            out.push(FilterSpec {
                name: "Block inbound connections".into(),
                layer,
                block: true,
                weight: W_CATCH_ALL,
                conds: vec![],
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_plan() {
        let mut p = Profile::default();
        p.apps.push(model::AppEntry {
            enabled: true,
            ..model::AppEntry::new("C:\\x\\a.exe")
        });
        let f = build(&p);
        assert!(f.iter().any(|f| f.name == "Block outbound connections"));
        assert!(f.iter().any(|f| f.name == "Allowed apps"));
        assert!(f.iter().any(|f| f.name.starts_with("Blocklist: Microsoft spying")));
        // DNS system rule is tied to the Dnscache service, never to every app.
        let dns: Vec<_> = f.iter().filter(|f| f.name == "System rule: DNS client").collect();
        assert!(!dns.is_empty());
        for d in dns {
            assert!(d.conds.iter().any(|c| matches!(c, Cond::App(Who::Service(_)))));
        }
    }

    #[test]
    fn learning_mode_holds_blocked_apps() {
        let mut p = Profile::default();
        p.apps.push(model::AppEntry::new("C:\\x\\blocked.exe"));
        p.apps.push(model::AppEntry { enabled: true, ..model::AppEntry::new("C:\\x\\ok.exe") });
        let held = |f: &[FilterSpec]| f.iter().filter(|f| f.name == "Blocked apps (Learning)").count();

        // Normal mode: the catch-all holds them, so they need no filter of their own.
        assert_eq!(held(&build(&p)), 0);

        // Learning: the catch-all is gone, and the blocked program is held (IPv4 and IPv6).
        p.settings.mode = 3;
        let f = build(&p);
        assert!(!f.iter().any(|f| f.name == "Block outbound connections"));
        assert_eq!(held(&f), 2);
        for x in f.iter().filter(|f| f.name == "Blocked apps (Learning)") {
            assert!(x.block && x.weight == W_APP);
            assert_eq!(x.conds, vec![Cond::App(Who::File("C:\\x\\blocked.exe".into()))]);
        }
        let allowed = f.iter().find(|f| f.name == "Allowed apps").unwrap();
        assert!(allowed.conds.contains(&Cond::App(Who::File("C:\\x\\ok.exe".into()))));

        // Allowing the program releases it; with outbound blocking off nothing is held.
        p.apps[0].enabled = true;
        assert_eq!(held(&build(&p)), 0);
        p.apps[0].enabled = false;
        p.settings.block_outbound = false;
        assert_eq!(held(&build(&p)), 0);
    }

    #[test]
    fn quick_modes_and_lan_only() {
        let mut p = Profile::default();
        p.settings.mode = 1;
        let f = build(&p);
        assert!(f.iter().any(|f| f.block && f.conds.is_empty() && f.weight == W_IMPORTANT - 1));
        assert!(f.iter().all(|f| f.block || f.weight == W_IMPORTANT), "only loopback is allowed");
        assert!(!f.iter().any(|f| f.name == "Allowed apps"));

        p.settings.mode = 2;
        let f = build(&p);
        assert!(!f.iter().any(|f| f.name == "Block outbound connections"));
        assert!(f.iter().any(|f| f.name == "Block inbound connections"));

        p.settings.mode = 0;
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        p.apps.push(model::AppEntry { enabled: true, lan_only: true, ..model::AppEntry::new(&format!("{root}\\notepad.exe")) });
        let f = build(&p);
        let lan: Vec<_> = f.iter().filter(|f| f.name == "Local network only apps").collect();
        assert!(!lan.is_empty());
        assert!(lan.iter().all(|f| f.conds.iter().any(|c| matches!(c, Cond::Remote(_)))));
    }

    #[test]
    fn allow_everything_rule_never_disables_blocking() {
        let mut p = Profile::default();
        let mut r = Rule::new();
        r.name = "oops".into(); // Allow, no apps, no address, no port, any protocol
        assert!(r.allows_everything());
        p.user_rules.push(r);
        let f = build(&p);
        assert!(!f.iter().any(|f| f.name == "User rule: oops"), "must be skipped");
        assert!(f.iter().any(|f| f.name == "Block outbound connections"));
        // A block rule with no conditions is fine (it blocks), and so is an allow rule with a port.
        let mut port = Rule::new();
        port.remote = "443".into();
        assert!(!port.allows_everything() && port.allows_all_apps());
    }

    #[test]
    fn pattern_rule_matching_nothing_is_skipped() {
        let mut r = Rule::new();
        r.apps = vec![r"C:\NoSuchFolder\App_*\x.exe".into()];
        assert!(rule_filters(&r, "t").is_empty(), "must not widen to every app");
        let mut r = Rule::new();
        r.remote = "no-such-host.invalid".into();
        assert!(rule_filters(&r, "t").is_empty(), "unresolved name must not mean any address");
    }

    #[test]
    fn mixed_items_split() {
        let mut r = Rule::new();
        r.remote = "53;224.0.0.251:5353;[ff02::fb]:5353;10.0.0.0/8".into();
        let f = rule_filters(&r, "t");
        assert!(f.iter().all(|f| f.layer.outbound()));
        assert!(f.iter().any(|f| f.layer == Layer::ConnectV6));
    }
}
