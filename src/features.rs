// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! The newer features: tray icon and quick modes, learning mode, password lock,
//! tamper protection, website names and path patterns kept up to date, hosts-file
//! watch, online blocklists, traffic per app, upload limits and "allow an open app".

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui::{self, CornerRadius, RichText, Stroke, Ui, Vec2};
use egui_extras::Column;

use crate::app::{col, empty, hint, sort_header, table, CitadelApp, Confirm, Tab, ROW_H};
use crate::extras;
use crate::model::{self, MODE_NAMES};
use crate::theme::{self, semibold, Pal};
use crate::tray::{Tray, TrayAction};

/// How long learning mode runs unless switched off sooner.
pub const LEARNING_SECS: i64 = 30 * 60;
/// The Learning mode offered with the very first "Enable filters" after install.
pub const FIRST_LEARNING_SECS: i64 = 5 * 60;

#[derive(Default)]
pub struct AppTraffic {
    pub path: String,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub conns: usize,
}

#[derive(Default)]
pub struct Traffic {
    last_total: Option<(Instant, u64, u64)>,
    /// (download, upload) in bytes per second, newest last.
    pub hist: VecDeque<(f64, f64)>,
    seen: HashMap<(u32, u32, u32, u32), (u64, u64)>,
    prev_by_path: HashMap<String, (u64, u64)>,
    acc_by_path: HashMap<String, (u64, u64)>,
    pid_path: HashMap<u32, String>,
    pub per_app: Vec<AppTraffic>,
    last: Option<Instant>,
}

#[derive(Default)]
pub struct Features {
    /// Skipped-event count last seen, and when the "very many blocked connections" note was shown.
    pub skipped_seen: u64,
    pub skipped_note_at: Option<Instant>,
    pub tray: Option<Tray>,
    tray_state: Option<(bool, u8)>,
    pub quit: bool,
    // lock
    pub unlocked: bool,
    pub unlock_open: bool,
    pub unlock_pw: String,
    pub unlock_err: Option<String>,
    pub lock_new: String,
    pub lock_new2: String,
    pub lock_old: String,
    pub lock_msg: Option<(String, bool)>,
    // learning
    pub learned: usize,
    /// The first-start Learning mode was begun for the filters being installed right now.
    pub first_learning: bool,
    // background checks
    last_tamper: Option<Instant>,
    tamper_rx: Option<mpsc::Receiver<Option<usize>>>,
    last_sig: Option<Instant>,
    sig_rx: Option<mpsc::Receiver<String>>,
    pub applied_sig: String,
    last_hosts: Option<Instant>,
    pub hosts_alert: Option<String>,
    last_lists: Option<Instant>,
    lists_rx: Option<mpsc::Receiver<(String, Result<usize, String>)>>,
    pub list_status: HashMap<String, String>,
    pub url_input: String,
    pub domain_url_input: String,
    domains_rx: Option<mpsc::Receiver<DomainMsg>>,
    /// Names Citadel's hosts-file section blocks right now (None = not checked yet).
    pub domains_active: Option<usize>,
    /// A change to the website lists still has to reach the hosts file (an update was running, or
    /// Citadel wasn't elevated).
    hosts_rewrite_pending: bool,
    // traffic
    pub traffic: Traffic,
    // dialogs
    pub pick_open: bool,
    pub windows: Vec<extras::OpenWindow>,
    pub limit_edit: Option<(String, u32)>,
    limit_rx: Option<mpsc::Receiver<Result<(String, u32), String>>>,
    pub path_edit: Option<(String, String)>,
    pub listen_only: bool,
    /// Packets log: hide packets blocked by Windows Firewall or other filters.
    pub only_citadel: bool,
    /// A new blocked-app notice is waiting and the window may need to come forward.
    pub raise_pending: bool,
    /// The window is hidden in the tray.
    pub in_tray: std::sync::atomic::AtomicBool,
    /// Packets log sorting: (column, ascending). None = newest first.
    pub log_sort: Option<(usize, bool)>,
    /// Settings as they were when the Settings window opened (Cancel puts them back).
    pub settings_backup: Option<crate::model::Settings>,
    /// Sort order of each tab's table: tab name -> (column, ascending).
    pub sorts: HashMap<&'static str, (usize, bool)>,
    /// Apps tab filter: 0 all, 1 allowed, 2 blocked.
    pub apps_filter: u8,
    /// Is the "Citadel" start-up task set? (None until first looked up.)
    pub autostart: Option<bool>,
    pub autostart_err: Option<String>,
    /// Started with --tray (by the start-up task): hide in the tray once it exists.
    pub tray_start: Option<bool>,
    /// "Check access" report for one app.
    pub access: Option<AccessReport>,
    /// Why the last filter update failed (shown until one succeeds).
    pub apply_error: Option<String>,
    /// "Before updating" pop-up: Some((websites, force)).
    pub update_prompt: Option<(bool, bool)>,
    /// What the person switched off for the update, to offer switching it back on.
    pub paused_filters: bool,
    pub paused_defender: bool,
    pub restore_prompt: bool,
    defender_rx: Option<mpsc::Receiver<(bool, Result<(), String>)>>,
    pub defender_msg: Option<(String, bool)>,
    ip_pending: usize,
    /// What each "any version" path pattern matches on disk (refreshed every 5 s).
    pub pattern_cache: HashMap<String, (Instant, Vec<String>)>,
    // update check
    pub update_found: Option<crate::update::Release>,
    pub update_dismissed: Option<String>,
    /// Set by "Check now": ask GitHub right away and report the outcome.
    pub update_now: bool,
    pub update_manual: bool,
    /// Show the one-time "update available" window.
    pub update_popup: bool,
    last_update: Option<Instant>,
    update_rx: Option<mpsc::Receiver<Result<Option<crate::update::Release>, String>>>,
}

pub struct AccessReport {
    pub path: String,
    pub lines: Vec<(bool, String)>,
    pub verdict: (bool, String),
}

/// Progress of a website-list update.
enum DomainMsg {
    /// One list downloaded (or failed).
    One(String, Result<usize, String>),
    /// The hosts file was rewritten: (new hosts text, names blocked, lists left out as too big
    /// with their size) or why not.
    Written(Result<(String, usize, Vec<(String, usize)>), String>),
}

fn human_rate(b: f64) -> String {
    if b >= 1_048_576.0 {
        format!("{:.1} MB/s", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.0} KB/s", b / 1024.0)
    } else if b > 0.0 {
        format!("{b:.0} B/s")
    } else {
        "—".into()
    }
}

fn human_bytes(b: u64) -> String {
    let b = b as f64;
    if b >= 1_073_741_824.0 {
        format!("{:.2} GB", b / 1_073_741_824.0)
    } else if b >= 1_048_576.0 {
        format!("{:.1} MB", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.0} KB", b / 1024.0)
    } else if b > 0.0 {
        format!("{b:.0} B")
    } else {
        "—".into()
    }
}

impl CitadelApp {
    pub(crate) fn features_init(&mut self, ctx: &egui::Context) {
        if self.shot.is_none() {
            self.fx.tray = Tray::new(ctx, self.filters_on, self.profile.settings.mode);
        }
    }

    /// Is the password lock on and not yet unlocked?
    pub(crate) fn locked(&self) -> bool {
        self.profile.settings.lock.is_some() && !self.fx.unlocked
    }

    pub(crate) fn set_sort(&mut self, key: &'static str, sort: Option<(usize, bool)>) {
        match sort {
            Some(v) => {
                self.fx.sorts.insert(key, v);
            }
            None => {
                self.fx.sorts.remove(key);
            }
        }
    }

    pub(crate) fn show_window(&self, ctx: &egui::Context) {
        self.fx.in_tray.store(false, std::sync::atomic::Ordering::Relaxed);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    pub(crate) fn hide_to_tray(&mut self, ctx: &egui::Context) {
        self.fx.in_tray.store(true, std::sync::atomic::Ordering::Relaxed);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        // Hiding locks Citadel again.
        if self.profile.settings.lock.is_some() {
            self.fx.unlocked = false;
        }
    }

    /// Switch quick mode (Normal / Block everything / Allow all outgoing / Learning).
    pub(crate) fn set_mode(&mut self, m: u8) {
        if self.locked() {
            self.fx.unlock_open = true;
            return;
        }
        let s = &mut self.profile.settings;
        if s.mode == m {
            return;
        }
        let was_learning = s.mode == 3;
        s.mode = m;
        s.learning_until = if m == 3 { Some(model::now() + LEARNING_SECS) } else { None };
        if m == 3 {
            self.fx.learned = 0;
        }
        let msg = match m {
            0 if was_learning => format!("Learning finished: {} app(s) were allowed. Back to normal.", self.fx.learned),
            0 => "Normal mode.".to_string(),
            1 => "Block everything: no app can use the network now.".to_string(),
            2 => "All outgoing connections are allowed now (blocklists still apply).".to_string(),
            _ => "Learning for 30 minutes: apps that connect now are allowed and remembered.".to_string(),
        };
        self.say(msg, false);
        self.changed(true);
        if !self.filters_on && m != 0 {
            self.say(format!("{} is saved; it takes effect when you enable filters.", MODE_NAMES[m as usize]), false);
        }
    }

    /// Is this the first "Enable filters" after install, with nothing else chosen yet?
    pub(crate) fn first_learning_due(&self) -> bool {
        self.elevated && self.profile.settings.learn_first && self.profile.settings.mode == 0
    }

    /// "Enable filters", with a few minutes of Learning first when this is the first time. The
    /// filters are installed already in Learning mode, so the VPN and other apps in use are
    /// allowed and remembered, and Citadel returns to Normal by itself (see `features_logic`).
    pub(crate) fn enable_with_first_learning(&mut self) {
        if self.first_learning_due() {
            let s = &mut self.profile.settings;
            s.learn_first = false;
            s.mode = 3;
            s.learning_until = Some(model::now() + FIRST_LEARNING_SECS);
            self.fx.learned = 0;
            self.fx.first_learning = true;
            self.say("Learning for 5 minutes: apps that connect now are allowed and remembered.", false);
        }
        self.apply();
    }

    // ------------------------------------------------------------ background work

    pub(crate) fn features_logic(&mut self, ctx: &egui::Context) {
        self.tray_logic(ctx);
        if self.shot.is_some() {
            return;
        }
        let now = Instant::now();
        let due = |t: &Option<Instant>, secs: u64| t.map(|t| now.duration_since(t) >= Duration::from_secs(secs)).unwrap_or(true);

        // Learning mode ends by itself.
        if self.profile.settings.mode == 3 {
            if let Some(t) = self.profile.settings.learning_until {
                if model::now() >= t {
                    self.set_mode(0);
                }
            }
        }

        // Tamper protection: our filters must all still be there.
        if let Some(rx) = &self.fx.tamper_rx {
            if let Ok(count) = rx.try_recv() {
                self.fx.tamper_rx = None;
                if let Some(n) = count {
                    if self.filters_on && !self.busy && n < self.filter_count() {
                        self.say("Something removed Citadel's filters — they have been put back.", true);
                        self.apply();
                    }
                }
            }
        }
        let s = &self.profile.settings;
        if s.tamper_protection && self.filters_on && self.elevated && !self.busy && self.fx.tamper_rx.is_none() && due(&self.fx.last_tamper, 15) {
            self.fx.last_tamper = Some(now);
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(crate::wfp::installed().ok().map(|m| m.len()));
            });
            self.fx.tamper_rx = Some(rx);
        }

        // Update check: asks GitHub for the newest release at start-up and every 6 hours.
        if let Some(rx) = &self.fx.update_rx {
            if let Ok(res) = rx.try_recv() {
                self.fx.update_rx = None;
                let manual = std::mem::take(&mut self.fx.update_manual);
                match res {
                    Ok(Some(rel)) => {
                        let is_new = self.fx.update_found.as_ref().map(|r| r.version != rel.version).unwrap_or(true);
                        if is_new {
                            self.say(format!("Citadel {} is available.", rel.version), false);
                        }
                        if manual || self.profile.settings.update_notified != rel.version {
                            self.fx.update_popup = true;
                        }
                        self.fx.update_found = Some(rel);
                    }
                    Ok(None) => {
                        self.fx.update_found = None;
                        if manual {
                            self.say("You have the latest version of Citadel.", false);
                        }
                    }
                    Err(e) => {
                        if manual {
                            self.say(format!("Couldn't check for updates: {e}"), true);
                        }
                    }
                }
            }
        }
        let want_update = self.fx.update_now || (self.profile.settings.check_updates && due(&self.fx.last_update, 6 * 3600));
        if want_update && self.fx.update_rx.is_none() {
            self.fx.update_now = false;
            self.fx.last_update = Some(now);
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(crate::update::check());
            });
            self.fx.update_rx = Some(rx);
        }

        // App path patterns and website names: re-check what they point to every minute.
        if let Some(rx) = &self.fx.sig_rx {
            if let Ok(sig) = rx.try_recv() {
                self.fx.sig_rx = None;
                if self.fx.applied_sig.is_empty() {
                    self.fx.applied_sig = sig;
                } else if sig != self.fx.applied_sig {
                    self.fx.applied_sig = sig;
                    if self.filters_on && self.elevated {
                        self.say("An app was updated or a website changed address — filters refreshed.", false);
                        self.apply();
                    }
                }
            }
        }
        if self.filters_on && self.fx.sig_rx.is_none() && due(&self.fx.last_sig, 60) {
            self.fx.last_sig = Some(now);
            let profile = self.profile.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(dynamic_signature(&profile));
            });
            self.fx.sig_rx = Some(rx);
        }

        // Hosts file watch. Not while Citadel's own website-list update is writing the file: its
        // change is approved only once that update reports back, so checking in between would
        // flag Citadel's own edit.
        if self.profile.settings.hosts_protect
            && self.fx.hosts_alert.is_none()
            && self.fx.domains_rx.is_none()
            && due(&self.fx.last_hosts, 10)
        {
            self.fx.last_hosts = Some(now);
            if let Some(text) = extras::read_hosts() {
                let fp = extras::fingerprint(&text);
                match &self.profile.hosts_hash {
                    None => {
                        self.profile.hosts_hash = Some(fp);
                        self.profile.hosts_backup = Some(text);
                        self.changed(false);
                    }
                    Some(h) if *h != fp => {
                        self.fx.hosts_alert = Some(text);
                        self.show_window(ctx);
                    }
                    _ => {}
                }
            }
        }

        // Online blocklists: refresh copies older than a day.
        if let Some(rx) = &self.fx.lists_rx {
            let mut any = false;
            while let Ok((url, res)) = rx.try_recv() {
                any = true;
                self.fx.ip_pending = self.fx.ip_pending.saturating_sub(1);
                if self.fx.ip_pending == 0 && (self.fx.paused_filters || self.fx.paused_defender) {
                    self.fx.restore_prompt = true;
                }
                let msg = match res {
                    Ok(n) => format!("{n} {}, updated {}", if n == 1 { "address" } else { "addresses" }, crate::app::fmt_time(model::now())),
                    Err(e) => format!("Couldn't update: {e}"),
                };
                self.fx.list_status.insert(url, msg);
            }
            if any && self.filters_on {
                self.apply();
            }
        }
        if let Some(rx) = &self.fx.domains_rx {
            let mut msgs = vec![];
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
            for m in msgs {
                match m {
                    DomainMsg::One(url, res) => {
                        let msg = match res {
                            Ok(n) => format!("{n} sites, updated {}", crate::app::fmt_time(model::now())),
                            Err(e) => format!("Couldn't update: {e}"),
                        };
                        self.fx.list_status.insert(url, msg);
                    }
                    DomainMsg::Written(Ok((text, n, too_big))) => {
                        self.fx.domains_rx = None;
                        if self.fx.paused_filters || self.fx.paused_defender {
                            self.fx.restore_prompt = true;
                        }
                        self.fx.domains_active = Some(n);
                        // Citadel's own change to the hosts file is approved for hosts-file protection.
                        self.profile.hosts_hash = Some(extras::fingerprint(&text));
                        self.profile.hosts_backup = Some(text);
                        self.changed(false);
                        for (url, size) in &too_big {
                            self.fx.list_status.insert(
                                url.clone(),
                                format!("Not used: {size} sites is too many for the hosts file (limit {} in total)", model::HOSTS_NAME_LIMIT),
                            );
                        }
                        if !too_big.is_empty() {
                            self.say(
                                format!(
                                    "{} website list(s) left out: Windows slows down badly when the hosts file holds more than about {} names. \
                                     {n} sites from the other lists are blocked.",
                                    too_big.len(),
                                    model::HOSTS_NAME_LIMIT
                                ),
                                true,
                            );
                        } else if n > 0 {
                            self.say(format!("{n} bad websites are blocked through the hosts file."), false);
                        } else {
                            self.say("Website blocklists removed from the hosts file.", false);
                        }
                        self.run_pending_hosts_rewrite();
                    }
                    DomainMsg::Written(Err(e)) => {
                        self.fx.domains_rx = None;
                        if self.fx.paused_filters || self.fx.paused_defender {
                            self.fx.restore_prompt = true;
                        }
                        self.say(format!("Website lists downloaded, but {e}"), true);
                        self.run_pending_hosts_rewrite();
                    }
                }
            }
        }
        if (!self.profile.settings.blocklist_urls.is_empty() || !self.profile.settings.domain_list_urls.is_empty())
            && due(&self.fx.last_lists, 3600)
        {
            self.fx.last_lists = Some(now);
            self.update_lists(false);
            self.update_domain_lists(false);
            // Lists added while not elevated: write them into the hosts file once we are. Also
            // when the file holds more names than the limit (written by an older version).
            if self.fx.domains_rx.is_none()
                && self.elevated
                && !self.profile.settings.domain_list_urls.is_empty()
                && {
                    let n = extras::hosts_section_count();
                    n == 0 || n > model::HOSTS_NAME_LIMIT
                }
            {
                self.update_domain_lists_inner(false, true);
            }
        }

        self.run_pending_hosts_rewrite();

        // Traffic: sample once a second while its tab is open.
        if self.tab == Tab::Traffic && due(&self.fx.traffic.last, 1) {
            self.fx.traffic.last = Some(now);
            self.sample_traffic();
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        // Upload limit results.
        if let Some(rx) = &self.fx.limit_rx {
            if let Ok(res) = rx.try_recv() {
                self.fx.limit_rx = None;
                match res {
                    Ok((path, kbps)) => {
                        let i = self.profile.add_app(&path);
                        self.profile.apps[i].upload_kbps = kbps;
                        self.changed(false);
                        self.say(
                            if kbps == 0 { "Upload limit removed.".to_string() } else { format!("Upload limited to {kbps} KB/s.") },
                            false,
                        );
                    }
                    Err(e) => self.say(format!("Couldn't set the upload limit: {e}"), true),
                }
            }
        }
    }

    fn filter_count(&self) -> usize {
        self.fx_installed_count()
    }

    /// Learning mode: allow every app that is talking to the internet right now.
    pub(crate) fn learn_from_connections(&mut self) {
        if self.profile.settings.mode != 3 {
            return;
        }
        let paths: Vec<String> = self
            .conns
            .iter()
            .filter(|c| learnable(c))
            .map(|c| c.path.clone())
            .collect();
        let mut added = 0;
        for p in paths {
            match self.profile.find_app_for(&p) {
                Some(i) if self.profile.apps[i].enabled => {}
                Some(i) => {
                    self.profile.apps[i].enabled = true;
                    added += 1;
                }
                None => {
                    let i = self.profile.add_app(&p);
                    self.profile.apps[i].enabled = true;
                    added += 1;
                }
            }
        }
        if added > 0 {
            self.fx.learned += added;
            self.changed(false);
        }
    }

    pub(crate) fn update_lists(&mut self, force: bool) {
        let urls: Vec<String> = self
            .profile
            .settings
            .blocklist_urls
            .iter()
            .filter(|u| {
                force
                    || std::fs::metadata(model::online_list_path(u))
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().map(|e| e > Duration::from_secs(86_400)).unwrap_or(true))
                        .unwrap_or(true)
            })
            .cloned()
            .collect();
        if urls.is_empty() {
            return;
        }
        for u in &urls {
            self.fx.list_status.insert(u.clone(), "Updating…".into());
        }
        self.fx.ip_pending = urls.len();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for u in urls {
                let r = extras::download_list(&u);
                let _ = tx.send((u, r));
            }
        });
        self.fx.lists_rx = Some(rx);
    }

    /// Downloads website lists older than a day (or all, when forced), then rewrites Citadel's
    /// section of the hosts file. With `rewrite_only`, nothing is downloaded.
    pub(crate) fn update_domain_lists_inner(&mut self, force: bool, rewrite_only: bool) {
        if self.fx.domains_rx.is_some() {
            // Busy: a list was removed or changed meanwhile. Do it again when this one is done.
            self.fx.hosts_rewrite_pending = true;
            return;
        }
        if self.elevated {
            self.fx.hosts_rewrite_pending = false;
        }
        let all = self.profile.settings.domain_list_urls.clone();
        let stale: Vec<String> = all
            .iter()
            .filter(|u| {
                force
                    || std::fs::metadata(model::online_list_path(u))
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().map(|e| e > Duration::from_secs(86_400)).unwrap_or(true))
                        .unwrap_or(true)
            })
            .cloned()
            .collect();
        if stale.is_empty() && !rewrite_only && !force {
            return;
        }
        let downloads = if rewrite_only { vec![] } else { stale };
        for u in &downloads {
            self.fx.list_status.insert(u.clone(), "Updating…".into());
        }
        let elevated = self.elevated;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for u in downloads {
                let r = extras::download_domains(&u);
                let _ = tx.send(DomainMsg::One(u, r));
            }
            let res = if elevated {
                let (names, too_big) = model::domain_blocklist(&all);
                extras::write_hosts_section(&names).map(|t| (t, names.len(), too_big))
            } else {
                Err("blocking them needs administrator rights (Run as administrator).".to_string())
            };
            let _ = tx.send(DomainMsg::Written(res));
        });
        self.fx.domains_rx = Some(rx);
    }

    /// Writes the hosts file again when a list change arrived while an update was running (or
    /// before Citadel was elevated).
    fn run_pending_hosts_rewrite(&mut self) {
        if self.fx.hosts_rewrite_pending && self.elevated && self.fx.domains_rx.is_none() {
            self.update_domain_lists_inner(false, true);
        }
    }

    pub(crate) fn update_domain_lists(&mut self, force: bool) {
        if !self.profile.settings.domain_list_urls.is_empty() {
            self.update_domain_lists_inner(force, false);
        }
    }

    fn sample_traffic(&mut self) {
        let now = Instant::now();
        let (rx, tx) = extras::total_bytes();
        let t = &mut self.fx.traffic;
        if let Some((at, prx, ptx)) = t.last_total {
            let dt = now.duration_since(at).as_secs_f64().max(0.2);
            t.hist.push_back((rx.saturating_sub(prx) as f64 / dt, tx.saturating_sub(ptx) as f64 / dt));
            while t.hist.len() > 120 {
                t.hist.pop_front();
            }
        }
        t.last_total = Some((now, rx, tx));

        if !self.elevated {
            return;
        }
        let by_pid = extras::tcp_bytes_by_pid(&mut t.seen);
        let mut by_path: HashMap<String, (u64, u64, usize)> = HashMap::new();
        for (pid, (r, w)) in by_pid {
            let path = t
                .pid_path
                .entry(pid)
                .or_insert_with(|| crate::sys::process_path(pid).unwrap_or_else(|| format!("PID {pid}")))
                .clone();
            let e = by_path.entry(path).or_default();
            e.0 += r;
            e.1 += w;
            e.2 += 1;
        }
        let mut list = vec![];
        for (path, (r, w, n)) in by_path {
            let prev = t.prev_by_path.get(&path).copied().unwrap_or((r, w));
            let dr = r.saturating_sub(prev.0);
            let dw = w.saturating_sub(prev.1);
            let acc = t.acc_by_path.entry(path.clone()).or_default();
            acc.0 += dr;
            acc.1 += dw;
            t.prev_by_path.insert(path.clone(), (r, w));
            list.push(AppTraffic { path, rx_rate: dr as f64, tx_rate: dw as f64, rx_total: acc.0, tx_total: acc.1, conns: n });
        }
        // Apps that closed their connections keep their totals.
        for (path, acc) in &t.acc_by_path {
            if !list.iter().any(|a| &a.path == path) {
                list.push(AppTraffic { path: path.clone(), rx_total: acc.0, tx_total: acc.1, ..Default::default() });
            }
        }
        list.sort_by(|a, b| {
            (b.rx_rate + b.tx_rate)
                .partial_cmp(&(a.rx_rate + a.tx_rate))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then((b.rx_total + b.tx_total).cmp(&(a.rx_total + a.tx_total)))
        });
        t.per_app = list;
    }

    fn tray_logic(&mut self, ctx: &egui::Context) {
        let Some(tray) = &self.fx.tray else { return };
        let actions = tray.poll();
        let state = (self.filters_on, self.profile.settings.mode);
        if self.fx.tray_state != Some(state) {
            tray.update(state.0, state.1);
            self.fx.tray_state = Some(state);
        }
        for a in actions {
            match a {
                TrayAction::Show => self.show_window(ctx),
                TrayAction::Mode(m) => {
                    if self.locked() {
                        self.show_window(ctx);
                        self.fx.unlock_open = true;
                    } else {
                        self.set_mode(m);
                    }
                }
                TrayAction::ToggleFilters => {
                    self.show_window(ctx);
                    self.confirm = Some(if !self.elevated {
                        Confirm::NeedAdmin
                    } else if self.filters_on {
                        Confirm::Disable
                    } else {
                        Confirm::Enable
                    });
                }
                TrayAction::Exit => {
                    self.show_window(ctx);
                    self.fx.quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    // ------------------------------------------------------------ header / banner bits

    /// Quick-mode picker for the header.
    pub(crate) fn mode_picker(&mut self, ui: &mut Ui, p: &Pal) {
        let m = self.profile.settings.mode.min(3);
        let color = match m {
            1 => p.bad,
            2 => p.warn,
            3 => p.accent,
            _ => p.muted,
        };
        let mut pick = m;
        let label = if m == 3 {
            let left = self.profile.settings.learning_until.map(|t| t - model::now()).unwrap_or(0).max(0);
            format!("Learning · {}:{:02} left", left / 60, left % 60)
        } else {
            crate::i18n::t(MODE_NAMES[m as usize])
        };
        egui::ComboBox::from_id_salt("quick_mode")
            .selected_text(RichText::new(label).color(color).strong())
            .width(190.0)
            .show_ui(ui, |ui| {
                for (i, n) in MODE_NAMES.iter().enumerate() {
                    let tip = match i {
                        0 => "Your rules and allowed apps decide.",
                        1 => "Nothing may use the network (this PC talking to itself still works).",
                        2 => "Every app may connect out; blocklists still apply.",
                        _ => "For 30 minutes every app that connects is allowed and remembered.",
                    };
                    ui.selectable_value(&mut pick, i as u8, crate::i18n::t(n)).on_hover_text(tip);
                }
            })
            .response
            .on_hover_text("Quick mode");
        if pick != m {
            self.set_mode(pick);
        }
    }

    /// The bar shown when a password lock is set.
    pub(crate) fn lock_banner(&mut self, ui: &mut Ui, p: &Pal) {
        if self.profile.settings.lock.is_none() {
            return;
        }
        let locked = self.locked();
        egui::Panel::top("lock_banner")
            .frame(
                egui::Frame::new()
                    .fill(if locked { p.warn.gamma_multiply(0.14) } else { p.surface })
                    .inner_margin(egui::Margin::symmetric(16, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if locked {
                        ui.label(RichText::new(crate::i18n::t("🔒  Citadel is locked — you can look, but changes need the password.")).color(p.warn));
                        if ui.button(crate::i18n::t("Unlock…")).clicked() {
                            self.fx.unlock_open = true;
                        }
                    } else {
                        ui.label(RichText::new(crate::i18n::t("🔓  Unlocked")).color(p.muted));
                        if ui.small_button("Lock now").clicked() {
                            self.fx.unlocked = false;
                        }
                    }
                });
            });
    }

    /// A bar under the menu when a newer version is on GitHub.
    pub(crate) fn update_banner(&mut self, ui: &mut Ui, p: &Pal) {
        let Some(rel) = self.fx.update_found.clone() else { return };
        if self.fx.update_dismissed.as_deref() == Some(rel.version.as_str()) {
            return;
        }
        egui::Panel::top("update_banner")
            .frame(
                egui::Frame::new()
                    .fill(p.accent.gamma_multiply(0.14))
                    .inner_margin(egui::Margin::symmetric(16, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Citadel {} is available (you have {}).",
                            rel.version,
                            env!("CARGO_PKG_VERSION")
                        ))
                        .color(p.text),
                    );
                    if ui.button(crate::i18n::t("Download")).clicked() {
                        crate::sys::open_file(rel.installer.as_deref().unwrap_or(&rel.page));
                    }
                    if ui.small_button("What's new").clicked() {
                        crate::sys::open_file(&rel.page);
                    }
                    if ui.small_button("Later").clicked() {
                        self.fx.update_dismissed = Some(rel.version.clone());
                    }
                });
            });
    }

    // ------------------------------------------------------------ windows

    /// Works out why an app can or can't use the network: the profile, Citadel's filters as
    /// Windows has them installed, the quick mode, and recent blocks. Re-applies filters if an
    /// allowed app is missing from them.
    pub(crate) fn check_access(&mut self, path: &str) {
        let mut lines: Vec<(bool, String)> = vec![];
        let entry = self.profile.find_app_for(path).map(|i| self.profile.apps[i].clone());
        let s = &self.profile.settings;
        let mut ok = true;
        let mut verdict = String::new();

        match &entry {
            None => {
                ok = false;
                lines.push((false, "Not in your Apps list.".into()));
            }
            Some(a) => {
                let allowed = self.profile.app_allowed(a);
                if a.is_pattern() {
                    lines.push((true, format!("Allowed through the pattern {}", a.path)));
                }
                if allowed {
                    let how = match a.timer_end {
                        Some(t) => format!("Allowed by a timer — {} left.", crate::app::fmt_left(t - model::now())),
                        None => "Allowed (ticked).".into(),
                    };
                    lines.push((true, how));
                    if a.lan_only {
                        lines.push((false, "Local network only — the internet stays blocked for it.".into()));
                        ok = false;
                    }
                } else {
                    ok = false;
                    lines.push((false, "Not allowed (unticked, or its timer ran out).".into()));
                }
            }
        }
        if !self.filters_on {
            lines.push((true, "Filters are disabled — nothing is blocked by Citadel.".into()));
        }
        match s.mode {
            1 => {
                ok = false;
                lines.push((false, "Quick mode is Block everything — every app is blocked.".into()));
            }
            2 | 3 => lines.push((true, format!("Quick mode is {} — outgoing connections are allowed.", MODE_NAMES[s.mode as usize]))),
            _ => {}
        }

        // User allow rules without apps let every app through for their addresses/ports.
        for r in self.profile.user_rules.iter().filter(|r| r.enabled && r.allows_all_apps()) {
            if r.allows_everything() {
                lines.push((false, format!("User rule \"{}\" would allow every app everywhere — Citadel ignores it.", r.name)));
            } else {
                lines.push((true, format!("User rule \"{}\" lets every app through: {}.", r.name, r.summary())));
            }
        }

        // What Windows actually enforces.
        let mut reapplied = false;
        if self.filters_on && self.elevated && model::app_kind(path) == model::AppKind::File {
            let target = entry
                .as_ref()
                .filter(|a| a.is_pattern())
                .and_then(|a| self.pattern_matches(&a.path).first().cloned())
                .unwrap_or_else(|| path.to_string());
            match crate::wfp::filters_for_app(&target) {
                Ok(f) if f.is_empty() => {
                    if entry.as_ref().map(|a| self.profile.app_allowed(a)).unwrap_or(false) && s.mode == 0 {
                        lines.push((false, "Windows has no Citadel filter allowing it — the filters were out of date.".into()));
                        reapplied = true;
                    } else {
                        lines.push((true, "No app-specific Citadel filters installed (as expected).".into()));
                    }
                }
                Ok(f) => lines.push((true, format!("Installed in Windows: {}", f.join(", ")))),
                Err(e) => lines.push((false, format!("Couldn't read Windows' filters: {e}"))),
            }
        } else if !self.elevated {
            lines.push((false, "Run as administrator to see what Windows enforces.".into()));
        }

        // Digital signature.
        if s.check_signatures && model::app_kind(path) == model::AppKind::File && std::path::Path::new(path).is_file() {
            let t = crate::sig::check_now(path);
            match (&t, crate::sig::impostor(path, &t)) {
                _ if crate::sig::is_self(path) => lines.push((true, "This is Citadel itself (not code-signed yet).".into())),
                (_, Some(w)) => lines.push((false, w)),
                (crate::sig::Trust::Signed(who), None) => lines.push((true, format!("Digitally signed by {who}."))),
                (crate::sig::Trust::Unsigned, None) => lines.push((false, "Not digitally signed — Windows can't tell who made it.".into())),
                (crate::sig::Trust::Invalid(why), None) => lines.push((false, format!("Its digital signature isn't valid: {why}."))),
            }
        }

        // Recent blocks.
        let blocks: Vec<&crate::app::LogRow> = self.log.iter().filter(|r| r.path.eq_ignore_ascii_case(path)).collect();
        if blocks.is_empty() {
            lines.push((true, "No blocked connections logged for it since Citadel started.".into()));
        } else {
            let last = blocks[0];
            let by_other = blocks.iter().filter(|r| r.filter.starts_with("Other filter")).count();
            lines.push((
                false,
                format!(
                    "{} blocked connection(s); last at {} to {} by \"{}\".",
                    blocks.len(),
                    crate::app::fmt_time(last.time),
                    last.remote,
                    last.filter
                ),
            ));
            if by_other > 0 {
                lines.push((false, format!("{by_other} of them by Windows Firewall or another program, not Citadel.")));
            }
            if blocks.iter().any(|r| r.filter.contains("blocklist") || r.filter.contains("Blocklist")) {
                lines.push((false, "Some were stopped by a blocklist — the address is on a bad-address list.".into()));
            }
        }

        if reapplied {
            verdict = "Citadel's filters were out of date; they are being re-applied now. Try the app again in a few seconds.".into();
            ok = false;
            self.apply();
        } else if verdict.is_empty() {
            verdict = if ok {
                "Citadel lets this app connect. If it still can't, the cause is elsewhere: another firewall, \
                 a proxy/VPN, the site itself, or the app's own settings (e.g. Brave Shields, secure DNS)."
                    .into()
            } else {
                "Citadel is blocking this app — see the reasons above.".into()
            };
        }
        self.fx.access = Some(AccessReport { path: path.to_string(), lines, verdict: (ok, verdict) });
    }

    /// A ⚠ next to a program that is unsigned, has a bad signature or looks disguised.
    pub(crate) fn sig_badge(&self, ui: &mut Ui, p: &Pal, path: &str) {
        match crate::sig::status(path) {
            None => ui.ctx().request_repaint_after(Duration::from_millis(400)),
            Some(t) => {
                if let Some(w) = crate::sig::warning(path, &t) {
                    ui.label(RichText::new("⚠").small().color(p.warn)).on_hover_text(w);
                }
            }
        }
    }

    fn access_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(rep) = &self.fx.access else { return };
        let mut open = true;
        let mut again = false;
        let path = rep.path.clone();
        egui::Window::new(RichText::new(crate::i18n::t("Check access")).font(semibold(15.0)))
            .id(egui::Id::new("access_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(560.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.app_icon(ui, p, &rep.path);
                    ui.label(RichText::new(crate::app::log_app_name(&rep.path).0).font(semibold(15.0)));
                });
                ui.label(RichText::new(&rep.path).small().color(p.muted));
                ui.add_space(6.0);
                for (good, line) in &rep.lines {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(if *good { "✔" } else { "✖" }).color(if *good { p.ok } else { p.bad }));
                        ui.label(line);
                    });
                }
                ui.add_space(6.0);
                let (ok, text) = &rep.verdict;
                egui::Frame::new()
                    .fill(if *ok { p.ok } else { p.warn }.gamma_multiply(0.12))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.label(text);
                    });
                ui.add_space(6.0);
                if ui.button(crate::i18n::t("Check again")).clicked() {
                    again = true;
                }
            });
        if !open {
            self.fx.access = None;
        } else if again {
            self.check_access(&path);
        }
    }

    /// Switches Windows Defender Firewall off/on in the background (all network profiles).
    fn defender(&mut self, off: bool) {
        if self.fx.defender_rx.is_some() {
            return;
        }
        self.fx.defender_msg = Some((
            if off { "Turning Windows Defender Firewall off…" } else { "Turning Windows Defender Firewall back on…" }.into(),
            false,
        ));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // Already in the wanted state: nothing to do (and nothing to switch back later).
            if extras::defender_firewall_on() == Some(!off) {
                let _ = tx.send((off, Err(String::new())));
                return;
            }
            let _ = tx.send((off, extras::set_defender_firewall(off)));
        });
        self.fx.defender_rx = Some(rx);
    }

    fn poll_defender(&mut self) {
        let Some(rx) = &self.fx.defender_rx else { return };
        let Ok((off, res)) = rx.try_recv() else { return };
        self.fx.defender_rx = None;
        match res {
            Ok(()) => {
                self.fx.paused_defender = off;
                self.fx.defender_msg = Some((
                    if off { "Windows Defender Firewall is off ✔" } else { "Windows Defender Firewall is back on ✔" }.into(),
                    false,
                ));
            }
            Err(e) if e.is_empty() => {
                if !off {
                    self.fx.paused_defender = false;
                }
                self.fx.defender_msg = Some((
                    if off { "Windows Defender Firewall was already off ✔" } else { "Windows Defender Firewall is on ✔" }.into(),
                    false,
                ));
            }
            Err(e) => {
                // The Control Panel page was opened instead; assume the person switches it there.
                if off {
                    self.fx.paused_defender = true;
                }
                self.fx.defender_msg = Some((e, true));
            }
        }
    }

    /// Pop-up shown before a manual list update, with one button for Citadel's filters and one
    /// for Microsoft Defender.
    fn update_prompt_window(&mut self, ctx: &egui::Context, p: &Pal) {
        self.poll_defender();
        let Some((websites, force)) = self.fx.update_prompt else { return };
        let mut open = true;
        let mut go = false;
        let mut cancel = false;
        let mut disable_filters = false;
        let mut defender_off = false;
        egui::Window::new(RichText::new(crate::i18n::t("Before updating the lists")).font(semibold(15.0)))
            .id(egui::Id::new("update_prompt"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(560.0, 0.0))
            .show(ctx, |ui| {
                ui.label(if websites {
                    "Big website lists can be held up by Citadel's filters and Windows Defender \
                     Firewall. For a smooth update you can switch them off for a moment:"
                } else {
                    "Downloads of address lists can be held up by Citadel's filters or Windows Defender Firewall. \
                     For a smooth update you can switch them off for a moment:"
                });
                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    // 1. Citadel's filters
                    theme::card(&mut cols[0], p, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new(crate::i18n::t("1. Citadel's filters")).font(semibold(13.5)));
                        if self.filters_on {
                            ui.label(RichText::new(crate::i18n::t("On — blocking apps you haven't allowed.")).small().color(p.muted));
                            ui.add_space(4.0);
                            if ui
                                .add_enabled(!self.busy, egui::Button::new(RichText::new(crate::i18n::t("Disable filters")).color(p.bad)).min_size(Vec2::new(150.0, 30.0)))
                                .clicked()
                            {
                                disable_filters = true;
                            }
                        } else {
                            ui.label(RichText::new(crate::i18n::t("Off ✔")).color(p.ok));
                        }
                    });
                    // 2. Windows Defender Firewall
                    theme::card(&mut cols[1], p, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new(crate::i18n::t("2. Windows Defender Firewall")).font(semibold(13.5)));
                        ui.label(RichText::new(crate::i18n::t("Windows' own firewall, running alongside Citadel.")).small().color(p.muted));
                        ui.add_space(4.0);
                        if ui
                            .add_enabled(
                                self.fx.defender_rx.is_none(),
                                egui::Button::new(RichText::new(crate::i18n::t("Turn off Defender Firewall")).color(p.bad)).min_size(Vec2::new(150.0, 30.0)),
                            )
                            .on_hover_text(
                                "Switches Windows Defender Firewall off for all networks. If Windows doesn't allow it from here, \
                                 the \"Turn Windows Defender Firewall on or off\" page opens so you can do it.",
                            )
                            .clicked()
                        {
                            defender_off = true;
                        }
                        if ui.add(egui::Button::new(crate::i18n::t("Open Windows Defender Firewall")).min_size(Vec2::new(150.0, 30.0))).clicked() {
                            extras::open_firewall_panel();
                        }
                        if let Some((m, warn)) = &self.fx.defender_msg {
                            ui.label(RichText::new(m).small().color(if *warn { p.warn } else { p.ok }));
                        }
                    });
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(crate::i18n::t("Both are optional. Citadel reminds you to switch them back on when the update finishes."))
                        .small()
                        .color(p.muted),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Update now", p.accent).clicked() {
                        go = true;
                    }
                    if ui.add(egui::Button::new(crate::i18n::t("Cancel")).min_size(Vec2::new(90.0, 32.0))).clicked() {
                        cancel = true;
                    }
                });
            });
        if disable_filters {
            if self.locked() {
                self.fx.unlock_open = true;
            } else {
                self.remove_filters();
                self.fx.paused_filters = true;
            }
        }
        if defender_off {
            self.defender(true);
        }
        if go {
            self.fx.update_prompt = None;
            if websites {
                self.update_domain_lists_inner(force, false);
            } else if force {
                self.update_lists(true);
            } else {
                self.update_lists(false);
            }
        } else if cancel || !open {
            self.fx.update_prompt = None;
        }
    }

    /// After an update: offer to switch back on what was switched off for it.
    fn restore_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.fx.restore_prompt || self.fx.update_prompt.is_some() {
            return;
        }
        let mut done = false;
        egui::Window::new(RichText::new(crate::i18n::t("Update finished — turn protection back on")).font(semibold(15.0)))
            .id(egui::Id::new("restore_prompt"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(480.0, 0.0))
            .show(ctx, |ui| {
                ui.label(crate::i18n::t("The lists are updated. Switch back on what you turned off:"));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if self.fx.paused_filters && !self.filters_on {
                        if theme::primary_button(ui, "Enable Citadel filters", p.ok).clicked() {
                            if self.locked() {
                                self.fx.unlock_open = true;
                            } else {
                                self.apply();
                                self.fx.paused_filters = false;
                            }
                        }
                    } else if self.fx.paused_filters {
                        ui.label(RichText::new(crate::i18n::t("Filters on ✔")).color(p.ok));
                    }
                    if self.fx.paused_defender {
                        if theme::primary_button(ui, "Turn Defender Firewall back on", p.ok).clicked() {
                            self.defender(false);
                        }
                    }
                });
                if let Some((m, warn)) = &self.fx.defender_msg {
                    ui.label(RichText::new(m).small().color(if *warn { p.warn } else { p.ok }));
                }
                ui.add_space(6.0);
                if ui.button(crate::i18n::t("Close")).clicked() {
                    done = true;
                }
            });
        self.poll_defender();
        if self.fx.paused_filters && self.filters_on {
            self.fx.paused_filters = false;
        }
        if done || (!self.fx.paused_filters && !self.fx.paused_defender) {
            self.fx.restore_prompt = false;
            self.fx.paused_filters = false;
            self.fx.paused_defender = false;
            self.fx.defender_msg = None;
        }
    }

    pub(crate) fn features_windows(&mut self, ctx: &egui::Context, p: &Pal) {
        self.update_prompt_window(ctx, p);
        self.restore_window(ctx, p);
        self.access_window(ctx, p);
        self.unlock_window(ctx, p);
        self.hosts_window(ctx, p);
        self.pick_window(ctx, p);
        self.limit_window(ctx, p);
        self.path_window(ctx, p);
        self.update_popup_window(ctx, p);
    }

    /// Pops up once for each new version (and when "Check now" finds one).
    fn update_popup_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.fx.update_popup {
            return;
        }
        let Some(rel) = self.fx.update_found.clone() else {
            self.fx.update_popup = false;
            return;
        };
        // Remember that this version has been announced, so it isn't shown again.
        if self.profile.settings.update_notified != rel.version {
            self.profile.settings.update_notified = rel.version.clone();
            self.changed(false);
        }
        let mut open = true;
        let mut download = false;
        let mut later = false;
        egui::Window::new(RichText::new(crate::i18n::t("Update available")).font(semibold(15.0)))
            .id(egui::Id::new("update_popup"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(420.0, 0.0))
            .show(ctx, |ui| {
                ui.label(RichText::new(format!("Citadel {} is available", rel.version)).font(semibold(16.0)));
                ui.label(RichText::new(format!("You have {}.", env!("CARGO_PKG_VERSION"))).color(p.muted));
                ui.add_space(6.0);
                ui.label(crate::i18n::t("Download the installer and run it to upgrade. Your settings and filters are kept."));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Download", p.accent).clicked() {
                        download = true;
                    }
                    if ui.button(crate::i18n::t("What's new")).clicked() {
                        crate::sys::open_file(&rel.page);
                    }
                    if ui.button(crate::i18n::t("Later")).clicked() {
                        later = true;
                    }
                });
            });
        if download {
            crate::sys::open_file(rel.installer.as_deref().unwrap_or(&rel.page));
            self.fx.update_popup = false;
        } else if later || !open {
            self.fx.update_popup = false;
        }
    }

    fn unlock_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.fx.unlock_open {
            return;
        }
        let mut open = true;
        let mut go = false;
        egui::Window::new(RichText::new(crate::i18n::t("Unlock Citadel")).font(semibold(15.0)))
            .id(egui::Id::new("unlock"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(crate::i18n::t("Enter the password to change filters, rules and settings."));
                let r = ui.add(egui::TextEdit::singleline(&mut self.fx.unlock_pw).password(true).desired_width(280.0));
                r.request_focus();
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go = true;
                }
                if let Some(e) = &self.fx.unlock_err {
                    ui.colored_label(p.bad, e);
                }
                if theme::primary_button(ui, "Unlock", p.accent).clicked() {
                    go = true;
                }
            });
        if go {
            let ok = self
                .profile
                .settings
                .lock
                .as_deref()
                .map(|s| crate::sys::check_lock(s, &self.fx.unlock_pw))
                .unwrap_or(true);
            self.fx.unlock_pw.clear();
            if ok {
                self.fx.unlocked = true;
                self.fx.unlock_open = false;
                self.fx.unlock_err = None;
            } else {
                self.fx.unlock_err = Some("That's not the password.".into());
            }
        }
        if !open {
            self.fx.unlock_open = false;
            self.fx.unlock_pw.clear();
        }
    }

    fn hosts_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(text) = self.fx.hosts_alert.clone() else { return };
        let mut choice: Option<bool> = None;
        egui::Window::new(RichText::new(crate::i18n::t("The hosts file was changed")).font(semibold(15.0)))
            .id(egui::Id::new("hosts_alert"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(480.0, 0.0))
            .show(ctx, |ui| {
                ui.label(
                    "Something changed Windows' hosts file, which decides where website names lead. \
                     Malware uses it to send you to fake sites. Did you or an app you trust make this change?",
                );
                let old = self.profile.hosts_backup.clone().unwrap_or_default();
                let added: Vec<&str> = text.lines().filter(|l| !old.lines().any(|o| o == *l)).take(8).collect();
                if !added.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(crate::i18n::t("New lines:")).strong());
                    for l in added {
                        ui.monospace(l);
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Restore the old file", p.bad).clicked() {
                        choice = Some(false);
                    }
                    if ui.add(egui::Button::new(crate::i18n::t("Keep the change")).min_size(Vec2::new(120.0, 32.0))).clicked() {
                        choice = Some(true);
                    }
                });
            });
        match choice {
            Some(true) => {
                self.profile.hosts_hash = Some(extras::fingerprint(&text));
                self.profile.hosts_backup = Some(text);
                self.fx.hosts_alert = None;
                self.changed(false);
            }
            Some(false) => {
                let old = self.profile.hosts_backup.clone().unwrap_or_default();
                match extras::restore_hosts(&old) {
                    Ok(()) => {
                        self.fx.hosts_alert = None;
                        self.say("The hosts file was restored.", false);
                    }
                    Err(e) => self.say(format!("Couldn't restore the hosts file (run as administrator): {e}"), true),
                }
            }
            None => {}
        }
    }

    fn pick_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.fx.pick_open {
            return;
        }
        let mut open = true;
        let mut allow: Option<String> = None;
        let wins = self.fx.windows.clone();
        let paths: Vec<String> = wins.iter().map(|w| w.path.clone()).collect();
        self.load_icons(ctx, paths.iter().map(|s| s.as_str()));
        egui::Window::new(RichText::new(crate::i18n::t("Allow an open app")).font(semibold(15.0)))
            .id(egui::Id::new("pick_window"))
            .open(&mut open)
            .collapsible(false)
            .default_size(Vec2::new(620.0, 460.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::t("Pick the window of the app that should get network access."));
                    if ui.small_button("⟳ Refresh").clicked() {
                        self.fx.windows = extras::open_windows();
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for w in &wins {
                        let entry = self.profile.find_app_for(&w.path);
                        let allowed = entry.map(|i| self.profile.app_allowed(&self.profile.apps[i])).unwrap_or(false);
                        ui.horizontal(|ui| {
                            self.app_icon(ui, p, &w.path);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&w.title).strong());
                                ui.label(RichText::new(&w.path).small().color(p.muted));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if allowed {
                                    theme::tag(ui, "Allowed", p.ok);
                                } else if ui.button(crate::i18n::t("Allow")).clicked() {
                                    allow = Some(w.path.clone());
                                }
                            });
                        });
                        ui.separator();
                    }
                });
            });
        if let Some(path) = allow {
            self.set_app(&path, true);
            self.say(format!("{} may use the network now.", self.display_name(&path)), false);
        }
        if !open {
            self.fx.pick_open = false;
        }
    }

    fn limit_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some((path, mut kbps)) = self.fx.limit_edit.clone() else { return };
        let mut open = true;
        let mut go = false;
        egui::Window::new(RichText::new(crate::i18n::t("Upload speed limit")).font(semibold(15.0)))
            .id(egui::Id::new("limit_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(420.0, 0.0))
            .show(ctx, |ui| {
                ui.label(RichText::new(self.display_name(&path)).strong());
                ui.label(
                    RichText::new(crate::i18n::t("Windows can only slow down uploads (sending), not downloads. Needs administrator rights."))
                        .small()
                        .color(p.muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for (v, l) in [(0u32, "No limit"), (64, "64 KB/s"), (256, "256 KB/s"), (1024, "1 MB/s"), (5120, "5 MB/s")] {
                        crate::theme::radio_value(ui, &mut kbps, v, l);
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::t("Custom:"));
                    ui.add(egui::DragValue::new(&mut kbps).range(0..=1_000_000).suffix(" KB/s"));
                });
                ui.add_space(6.0);
                if theme::primary_button(ui, "Apply", p.accent).clicked() {
                    go = true;
                }
            });
        if !open {
            self.fx.limit_edit = None;
            return;
        }
        self.fx.limit_edit = Some((path.clone(), kbps));
        if go {
            self.fx.limit_edit = None;
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let r = extras::set_upload_limit(&path, kbps).map(|_| (path, kbps));
                let _ = tx.send(r);
            });
            self.fx.limit_rx = Some(rx);
        }
    }

    fn path_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some((orig, mut text)) = self.fx.path_edit.clone() else { return };
        let mut open = true;
        let mut save = false;
        let matches = model::expand_app(&text);
        egui::Window::new(RichText::new(crate::i18n::t("App path")).font(semibold(15.0)))
            .id(egui::Id::new("path_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(620.0, 0.0))
            .show(ctx, |ui| {
                ui.label(crate::i18n::t("Use * for any text and ? for one character, so the entry keeps working after the app updates."));
                ui.add(egui::TextEdit::singleline(&mut text).desired_width(f32::INFINITY));
                ui.label(
                    RichText::new(format!("Example: C:\\Program Files\\WindowsApps\\Claude_*\\app\\claude.exe — matches {} file(s) now", matches.len()))
                        .small()
                        .color(p.muted),
                );
                for m in matches.iter().take(5) {
                    ui.label(RichText::new(format!("✔ {m}")).small().color(p.ok));
                }
                ui.add_space(6.0);
                if theme::primary_button(ui, "Save", p.accent).clicked() {
                    save = true;
                }
            });
        if !open {
            self.fx.path_edit = None;
            return;
        }
        self.fx.path_edit = Some((orig.clone(), text.clone()));
        if save {
            self.fx.path_edit = None;
            let text = text.trim().to_string();
            if text.is_empty() || (text != orig && self.profile.find_app(&text).is_some()) {
                self.say("That path is empty or already in the list.", true);
                return;
            }
            if let Some(i) = self.profile.find_app(&orig) {
                self.profile.apps[i].path = text.clone();
                self.profile.apps[i].undeletable = false;
                // Rules that named the old path follow it.
                for r in self.profile.user_rules.iter_mut() {
                    for a in r.apps.iter_mut() {
                        if a.eq_ignore_ascii_case(&orig) {
                            *a = text.clone();
                        }
                    }
                }
                self.selected = [text].into();
                self.changed(true);
            }
        }
    }

    // ------------------------------------------------------------ Traffic tab

    pub(crate) fn traffic_view(&mut self, ui: &mut Ui, p: &Pal) {
        let (down, up) = self.fx.traffic.hist.back().copied().unwrap_or((0.0, 0.0));
        // Windows' own running totals for all adapters (counted since they started, usually at boot).
        let (rx_total, tx_total) = self.fx.traffic.last_total.map(|(_, r, t)| (r, t)).unwrap_or((0, 0));
        let total = crate::i18n::t("total");
        let total_tip = crate::i18n::t("All network adapters, counted by Windows since they started.");
        theme::card(ui, p, |ui| {
            ui.horizontal(|ui| {
                // Every speed and total sits in a slot as wide as its longest possible text, so the
                // numbers can change without pushing anything else sideways.
                let body = egui::TextStyle::Body.resolve(ui.style());
                let (rate_w, total_w, slot_h) = {
                    let r = ui.painter().layout_no_wrap("000.0 MB/s".into(), semibold(18.0), egui::Color32::WHITE);
                    let t = ui.painter().layout_no_wrap(format!("{total} 0000.00 GB"), body, egui::Color32::WHITE);
                    (r.size().x + 6.0, t.size().x + 6.0, r.size().y)
                };
                let slot = |ui: &mut Ui, w: f32, text: RichText, tip: Option<&str>| {
                    ui.allocate_ui_with_layout(Vec2::new(w, slot_h), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.set_min_size(Vec2::new(w, slot_h));
                        let r = ui.label(text);
                        if let Some(t) = tip {
                            r.on_hover_text(t);
                        }
                    });
                };
                theme::draw_arrow(ui, false, p.accent);
                ui.label(RichText::new(crate::i18n::t("Download")).color(p.accent));
                slot(ui, rate_w, RichText::new(human_rate(down)).font(semibold(18.0)), None);
                slot(ui, total_w, RichText::new(format!("{total} {}", human_bytes(rx_total))).color(p.accent), Some(total_tip.as_str()));
                ui.add_space(20.0);
                theme::draw_arrow(ui, true, p.warn);
                ui.label(RichText::new(crate::i18n::t("Upload")).color(p.warn));
                slot(ui, rate_w, RichText::new(human_rate(up)).font(semibold(18.0)), None);
                slot(ui, total_w, RichText::new(format!("{total} {}", human_bytes(tx_total))).color(p.warn), Some(total_tip.as_str()));
                // The note on the right only shows when there is room, so it never crowds the totals.
                if ui.available_width() > 240.0 {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(crate::i18n::t("All network adapters · last 2 minutes")).small().color(p.muted));
                    });
                }
            });
            // The graph shrinks in a short window so the app table below keeps room to scroll.
            let graph_h = (ui.available_height() * 0.3).clamp(70.0, 130.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), graph_h), egui::Sense::hover());
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, CornerRadius::same(6), p.surface2);
            let hist: Vec<(f64, f64)> = self.fx.traffic.hist.iter().copied().collect();
            let max = hist.iter().map(|(a, b)| a.max(*b)).fold(1024.0, f64::max);
            for frac in [0.25f32, 0.5, 0.75] {
                let y = rect.bottom() - rect.height() * frac;
                painter.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)], Stroke::new(1.0, p.border));
            }
            let pts = |pick: fn(&(f64, f64)) -> f64| -> Vec<egui::Pos2> {
                let n = 120.0;
                hist.iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let x = rect.right() - (hist.len() - 1 - i) as f32 * rect.width() / (n - 1.0);
                        let y = rect.bottom() - 4.0 - (pick(v) / max) as f32 * (rect.height() - 8.0);
                        egui::pos2(x, y)
                    })
                    .collect()
            };
            if hist.len() > 1 {
                painter.add(egui::Shape::line(pts(|v| v.0), Stroke::new(2.0, p.accent)));
                painter.add(egui::Shape::line(pts(|v| v.1), Stroke::new(2.0, p.warn)));
            }
            painter.text(
                rect.left_top() + Vec2::new(6.0, 4.0),
                egui::Align2::LEFT_TOP,
                human_rate(max),
                egui::FontId::proportional(11.0),
                p.muted,
            );
        });
        ui.add_space(10.0);
        if !self.elevated {
            empty(ui, p, "Traffic per app needs administrator rights (Windows only shares per-connection counters with administrators).");
            return;
        }
        let list: Vec<usize> = (0..self.fx.traffic.per_app.len())
            .filter(|&i| self.matches(&[&self.fx.traffic.per_app[i].path]))
            .collect();
        if list.is_empty() {
            empty(ui, p, "Measuring… apps appear here as they send or receive data (TCP, IPv4).");
            return;
        }
        let mut sort = self.fx.sorts.get("traffic").copied();
        let mut list = list;
        if let Some((c, asc)) = sort {
            let t = &self.fx.traffic.per_app;
            match c {
                0 => list.sort_by_cached_key(|&i| t[i].path.rsplit('\\').next().unwrap_or("").to_lowercase()),
                1 => list.sort_by(|&a, &b| t[a].rx_rate.total_cmp(&t[b].rx_rate)),
                2 => list.sort_by(|&a, &b| t[a].tx_rate.total_cmp(&t[b].tx_rate)),
                3 => list.sort_by_key(|&i| t[i].rx_total),
                4 => list.sort_by_key(|&i| t[i].tx_total),
                5 => list.sort_by_key(|&i| t[i].conns),
                _ => list.sort_by_key(|&i| self.profile.find_app_for(&t[i].path).map(|k| self.profile.apps[k].upload_kbps).unwrap_or(0)),
            }
            if !asc {
                list.reverse();
            }
        }
        let paths: Vec<String> = list.iter().map(|&i| self.fx.traffic.per_app[i].path.clone()).collect();
        let ctx = ui.ctx().clone();
        self.load_icons(&ctx, paths.iter().map(|s| s.as_str()));
        let mut limit: Option<String> = None;
        theme::card(ui, p, |ui| {
            table(ui, "traffic", true)
                .min_scrolled_height(80.0)
                .column(col(240.0))
                .column(col(110.0))
                .column(col(110.0))
                .column(col(110.0))
                .column(col(110.0))
                .column(col(70.0))
                .column(Column::remainder().clip(true))
                .header(28.0, |mut h| {
                    sort_header(&mut h, p, &["App", "Download", "Upload", "Received", "Sent", "Conns", "Upload limit"], &[], &mut sort)
                })
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let a = &self.fx.traffic.per_app[list[row.index()]];
                        row.col(|ui| {
                            self.app_icon(ui, p, &a.path);
                            ui.label(a.path.rsplit('\\').next().unwrap_or(&a.path)).on_hover_text(&a.path);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(human_rate(a.rx_rate)).color(p.accent));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(human_rate(a.tx_rate)).color(p.warn));
                        });
                        row.col(|ui| {
                            ui.label(human_bytes(a.rx_total));
                        });
                        row.col(|ui| {
                            ui.label(human_bytes(a.tx_total));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(a.conns.to_string()).color(p.muted));
                        });
                        let kbps = self.profile.find_app_for(&a.path).map(|i| self.profile.apps[i].upload_kbps).unwrap_or(0);
                        row.col(|ui| {
                            ui.label(if kbps == 0 { "—".to_string() } else { format!("{kbps} KB/s") });
                        });
                        let path = a.path.clone();
                        row.response().container_context_menu(|ui| {
                            if ui.add_enabled(path.contains('\\'), egui::Button::new(crate::i18n::t("Upload speed limit…"))).clicked() {
                                limit = Some(path.clone());
                                ui.close();
                            }
                            crate::views::research_menu(ui, &path);
                        });
                    });
                });
        });
        self.set_sort("traffic", sort);
        if let Some(path) = limit {
            if self.locked() {
                self.fx.unlock_open = true;
            } else {
                let cur = self.profile.find_app_for(&path).map(|i| self.profile.apps[i].upload_kbps).unwrap_or(0);
                self.fx.limit_edit = Some((path, cur));
            }
        }
    }

    // ------------------------------------------------------------ Blocklist: online lists

    pub(crate) fn online_lists_card(&mut self, ui: &mut Ui, p: &Pal) {
        if self.fx.domains_active.is_none() {
            self.fx.domains_active = Some(extras::hosts_section_count());
        }
        self.list_card(ui, p, false);
        ui.add_space(10.0);
        self.list_card(ui, p, true);
    }

    /// One panel of online lists: bad addresses (filters) or bad websites (hosts file).
    fn list_card(&mut self, ui: &mut Ui, p: &Pal, websites: bool) {
        let mut remove: Option<usize> = None;
        let mut add: Option<String> = None;
        let mut update = false;
        let urls = if websites {
            self.profile.settings.domain_list_urls.clone()
        } else {
            self.profile.settings.blocklist_urls.clone()
        };
        let presets: &[(&str, &str, &str)] = if websites { &model::DOMAIN_LIST_PRESETS } else { &model::IP_LIST_PRESETS };
        theme::card(ui, p, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                if websites {
                    ui.label(RichText::new(crate::i18n::t("Bad websites — scam, phishing, malware")).font(semibold(14.0)));
                    if let Some(n) = self.fx.domains_active.filter(|n| *n > 0) {
                        theme::tag(ui, &format!("{n} blocked"), p.ok);
                    }
                } else {
                    ui.label(RichText::new(crate::i18n::t("Bad IP addresses — attackers, botnets, criminal networks")).font(semibold(14.0)));
                }
            });
            ui.label(
                RichText::new(if websites {
                    "Website names are blocked through Windows' hosts file (needs administrator rights). Updated daily. \
                     Browsers using their own secure DNS (DNS over HTTPS) may skip the hosts file."
                } else {
                    "Blocked by Citadel's filters while filters are enabled, for all apps. Updated daily. \
                     Private and local network ranges in a list are always skipped."
                })
                .small()
                .color(p.muted),
            );
            ui.add_space(4.0);
            for (i, u) in urls.iter().enumerate() {
                let name = presets
                    .iter()
                    .find(|x| x.1 == u)
                    .map(|x| x.0.to_string())
                    .or_else(|| model::country_of_url(u).map(|n| format!("🌍 {n}")));
                ui.horizontal(|ui| {
                    match &name {
                        Some(n) => {
                            ui.label(RichText::new(n).strong()).on_hover_text(u);
                        }
                        None => {
                            ui.monospace(u);
                        }
                    }
                    let st = self.fx.list_status.get(u).cloned().unwrap_or_else(|| {
                        let text = std::fs::read_to_string(model::online_list_path(u)).unwrap_or_default();
                        let n = if websites { model::parse_domain_list(&text).len() } else { model::parse_online_list(&text).len() };
                        if n > 0 {
                            format!("{n} {}", match (websites, n == 1) { (true, true) => "site", (true, false) => "sites", (false, true) => "address", (false, false) => "addresses" })
                        } else {
                            "Not downloaded yet".into()
                        }
                    });
                    ui.label(RichText::new(st).small().color(p.muted));
                    if ui.small_button("✕").on_hover_text("Remove this list").clicked() {
                        remove = Some(i);
                    }
                });
            }
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt(if websites { "preset_sites" } else { "preset_ips" })
                    .selected_text("➕ Recommended lists")
                    .width(230.0)
                    .show_ui(ui, |ui| {
                        for (name, url, desc) in presets {
                            let have = urls.iter().any(|u| u == url);
                            let r = ui
                                .add_enabled(!have, egui::Button::new(format!("{}{name}", if have { "✔ " } else { "" })).frame(false))
                                .on_hover_text(*desc);
                            ui.label(RichText::new(*desc).small().color(p.muted));
                            if r.clicked() {
                                add = Some(url.to_string());
                            }
                            ui.separator();
                        }
                    });
                if !websites {
                    egui::ComboBox::from_id_salt("country_ips")
                        .selected_text("🌍 Block a country")
                        .width(170.0)
                        .show_ui(ui, |ui| {
                            ui.set_max_width(260.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new("Blocks every address of the country for all apps (a list from ipdeny.com is downloaded). Don't pick the country you live in.")
                                        .small()
                                        .color(p.muted),
                                )
                                .wrap(),
                            );
                            ui.separator();
                            let mut list: Vec<_> = model::COUNTRIES.iter().collect();
                            list.sort_by_key(|c| c.1);
                            for (code, name) in list {
                                let url = model::country_url(code);
                                let have = urls.iter().any(|u| *u == url);
                                let r = ui.add_enabled(!have, egui::Button::new(format!("{}{name}", if have { "✔ " } else { "" })).frame(false));
                                if r.clicked() {
                                    add = Some(url);
                                    ui.close();
                                }
                            }
                        });
                }
                let input = if websites { &mut self.fx.domain_url_input } else { &mut self.fx.url_input };
                ui.add(egui::TextEdit::singleline(input).hint_text("or paste a list address (https://…)").desired_width(300.0));
                if ui.button(crate::i18n::t("Add")).clicked() {
                    add = Some(input.trim().to_string());
                }
                if ui.add_enabled(!urls.is_empty(), egui::Button::new(crate::i18n::t("Update now"))).clicked() {
                    update = true;
                }
            });
        });
        if let Some(i) = remove {
            if websites {
                let u = self.profile.settings.domain_list_urls.remove(i);
                let _ = std::fs::remove_file(model::online_list_path(&u));
                self.changed(false);
                if self.elevated {
                    self.update_domain_lists_inner(false, true);
                } else {
                    self.fx.hosts_rewrite_pending = true;
                    self.say(
                        "List removed. Its sites stay in the hosts file until you run Citadel as administrator; then they are taken out.",
                        true,
                    );
                }
            } else {
                let u = self.profile.settings.blocklist_urls.remove(i);
                let _ = std::fs::remove_file(model::online_list_path(&u));
                self.changed(true);
            }
        }
        if let Some(u) = add {
            if !(u.starts_with("https://") || u.starts_with("http://")) {
                self.say("A list address starts with https://", true);
            } else if websites {
                if !self.profile.settings.domain_list_urls.contains(&u) {
                    self.profile.settings.domain_list_urls.push(u);
                    self.fx.domain_url_input.clear();
                    self.changed(false);
                    self.fx.update_prompt = Some((true, false));
                }
            } else if !self.profile.settings.blocklist_urls.contains(&u) {
                self.profile.settings.blocklist_urls.push(u);
                self.fx.url_input.clear();
                self.changed(false);
                self.fx.update_prompt = Some((false, false));
                if !self.filters_on {
                    self.say("The list is downloaded now and blocks as soon as you enable filters.", false);
                }
            }
        }
        if update {
            // Manual updates first show the "before updating" pop-up (filters / Defender).
            self.fx.update_prompt = Some((websites, true));
        }
    }

    // ------------------------------------------------------------ Settings: Protection page

    /// Returns (changed, reapply filters).
    pub(crate) fn protection_page(&mut self, ui: &mut Ui, p: &Pal) -> (bool, bool) {
        let mut changed = false;
        let mut reapply = false;
        {
            let s = &mut self.profile.settings;
            if crate::theme::check(ui, &mut s.tamper_protection, crate::i18n::t("Tamper protection")).changed() {
                changed = true;
            }
            hint(ui, p, "If something removes Citadel's filters, they are put back within 15 seconds.");
            if crate::theme::check(ui, &mut s.boottime, crate::i18n::t("Start-up protection")).changed() {
                changed = true;
                reapply = true;
            }
            hint(ui, p, "Blocks the network while Windows starts, until Citadel's filters are loaded.");
            if crate::theme::check(ui, &mut s.stealth, crate::i18n::t("Port-scan protection")).changed() {
                changed = true;
                reapply = true;
            }
            hint(ui, p, "Closed ports stay silent, so scanners can't map this PC.");
            if crate::theme::check(ui, &mut s.hosts_protect, crate::i18n::t("Hosts-file protection")).changed() {
                changed = true;
                self.profile.hosts_hash = None;
            }
            hint(ui, p, "Warns you when something changes the hosts file, and can put the old one back.");
            if crate::theme::check(ui, &mut s.close_to_tray, crate::i18n::t("Closing the window keeps Citadel in the tray")).changed() {
                changed = true;
            }
        }
        ui.add_space(10.0);
        ui.label(RichText::new(crate::i18n::t("Password lock")).font(semibold(13.5)));
        hint(ui, p, "Asks for a password before filters, rules or settings can be changed.");
        let has = self.profile.settings.lock.is_some();
        egui::Grid::new("lock_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            if has {
                ui.label(crate::i18n::t("Current password"));
                ui.add(egui::TextEdit::singleline(&mut self.fx.lock_old).password(true).desired_width(220.0));
                ui.end_row();
            }
            ui.label(if has { "New password" } else { "Password" });
            ui.add(egui::TextEdit::singleline(&mut self.fx.lock_new).password(true).desired_width(220.0));
            ui.end_row();
            ui.label(crate::i18n::t("Confirm"));
            ui.add(egui::TextEdit::singleline(&mut self.fx.lock_new2).password(true).desired_width(220.0));
            ui.end_row();
        });
        ui.horizontal(|ui| {
            if ui.button(if has { "Change password" } else { "Set password" }).clicked() {
                let ok_old = !has
                    || self.profile.settings.lock.as_deref().map(|s| crate::sys::check_lock(s, &self.fx.lock_old)).unwrap_or(false);
                if !ok_old {
                    self.fx.lock_msg = Some(("The current password is wrong.".into(), true));
                } else if self.fx.lock_new.chars().count() < 6 {
                    self.fx.lock_msg = Some(("Use at least 6 characters.".into(), true));
                } else if self.fx.lock_new != self.fx.lock_new2 {
                    self.fx.lock_msg = Some(("The two passwords don't match.".into(), true));
                } else if let Some(h) = crate::sys::make_lock(&self.fx.lock_new) {
                    self.profile.settings.lock = Some(h);
                    self.fx.unlocked = true;
                    self.fx.lock_msg = Some(("Password set. Citadel locks when you hide it or restart it.".into(), false));
                    changed = true;
                }
                self.fx.lock_old.clear();
                self.fx.lock_new.clear();
                self.fx.lock_new2.clear();
            }
            if has && ui.button(crate::i18n::t("Remove password")).clicked() {
                let ok = self.profile.settings.lock.as_deref().map(|s| crate::sys::check_lock(s, &self.fx.lock_old)).unwrap_or(false);
                if ok {
                    self.profile.settings.lock = None;
                    self.fx.lock_msg = Some(("Password lock removed.".into(), false));
                    changed = true;
                } else {
                    self.fx.lock_msg = Some(("Enter the current password to remove it.".into(), true));
                }
                self.fx.lock_old.clear();
            }
        });
        if let Some((m, err)) = &self.fx.lock_msg {
            ui.colored_label(if *err { p.bad } else { p.ok }, m);
        }
        (changed, reapply)
    }

    /// Refreshes the cached matches of these path patterns (at most every 5 seconds each).
    pub(crate) fn refresh_patterns<'a>(&mut self, paths: impl IntoIterator<Item = &'a str>) {
        for p in paths.into_iter().filter(|p| model::is_pattern(p)) {
            let stale = self
                .fx
                .pattern_cache
                .get(p)
                .map(|(t, _)| t.elapsed() > Duration::from_secs(5))
                .unwrap_or(true);
            if stale {
                self.fx.pattern_cache.insert(p.to_string(), (Instant::now(), model::expand_app(p)));
            }
        }
    }

    /// Files a pattern matched at the last refresh.
    pub(crate) fn pattern_matches(&self, path: &str) -> &[String] {
        self.fx.pattern_cache.get(path).map(|(_, v)| v.as_slice()).unwrap_or(&[])
    }

    pub(crate) fn open_pick_window(&mut self) {
        self.fx.windows = extras::open_windows();
        self.fx.pick_open = true;
    }
}

/// Learning mode: is this socket one that proves its app uses the network?
/// A TCP connection with a remote address does. UDP sockets never show a remote address,
/// so a UDP socket bound to anything but loopback counts too (QUIC, DNS, games, VoIP…).
fn learnable(c: &crate::sys::Conn) -> bool {
    if !c.path.contains('\\') {
        return false;
    }
    if !c.remote.is_empty() {
        return true;
    }
    if c.protocol.starts_with("UDP") {
        let host = c.local.rsplit_once(':').map(|x| x.0.trim_matches(['[', ']'])).unwrap_or("");
        return !(host.starts_with("127.") || host == "::1");
    }
    false
}

/// What app patterns and website names in the profile point to right now.
fn dynamic_signature(profile: &model::Profile) -> String {
    let mut parts = vec![];
    for a in profile.apps.iter().filter(|a| a.is_pattern()) {
        parts.push(model::expand_app(&a.path).join("|"));
    }
    let rules = profile.user_rules.iter().chain(profile.system_rules().iter()).filter(|r| r.enabled).cloned().collect::<Vec<_>>();
    for r in &rules {
        for a in r.apps.iter().filter(|a| model::is_pattern(a)) {
            parts.push(model::expand_app(a).join("|"));
        }
        if model::has_hosts(&r.remote) {
            parts.push(model::resolve_hosts(&r.remote));
        }
    }
    parts.join("\n")
}
