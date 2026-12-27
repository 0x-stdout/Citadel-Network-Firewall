// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's window and behaviour.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use egui_extras::{Column, TableBuilder};

use crate::model::{self, AppKind, BlockGroup, Profile, Rule};
use crate::sys;
use crate::theme::{self, semibold, Pal};
use crate::wfp;

pub(crate) const ROW_H: f32 = 34.0;
const ZOOM_MIN: f32 = 0.75;
const ZOOM_MAX: f32 = 2.5;
const ZOOM_STEP: f32 = 0.1;
/// Timer choices for "allow for a while" (seconds, label).
pub(crate) const TIMERS: [(i64, &str); 6] = [
    (300, "5 min"),
    (900, "15 min"),
    (3600, "1 hr"),
    (14400, "4 hr"),
    (43200, "12 hr"),
    (86400, "24 hr"),
];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Tab {
    Apps,
    Services,
    Uwp,
    SystemRules,
    UserRules,
    Blocklist,
    Connections,
    Traffic,
    Log,
}

const TABS: [(Tab, &str); 9] = [
    (Tab::Apps, "Apps"),
    (Tab::Services, "Services"),
    (Tab::Uwp, "UWP apps"),
    (Tab::SystemRules, "System rules"),
    (Tab::UserRules, "User rules"),
    (Tab::Blocklist, "Blocklist"),
    (Tab::Connections, "Connections"),
    (Tab::Traffic, "Traffic"),
    (Tab::Log, "Packets log"),
];

#[derive(Clone)]
pub(crate) enum Confirm {
    Enable,
    Disable,
    Exit,
    DeleteApps(Vec<String>),
    DeleteRules(Vec<String>),
    ClearLog,
    PurgeUnused,
    PurgeTimers,
    NeedAdmin,
    AllowApp(String),
}

pub(crate) struct Notice {
    pub path: String,
    pub remote: String,
    pub port: u16,
    pub protocol: u8,
    pub inbound: bool,
    pub time: i64,
}

pub(crate) struct LogRow {
    pub time: i64,
    pub path: String,
    pub local: String,
    pub remote: String,
    pub protocol: u8,
    pub filter: String,
    pub inbound: bool,
    pub allowed: bool,
}

pub(crate) struct RuleEditor {
    pub original: Option<String>,
    pub system: bool,
    pub rule: Rule,
    pub error: Option<String>,
    pub app_search: String,
    pub open: bool,
}

enum JobResult {
    Installed(Result<wfp::InstallReport, String>),
    Removed(Result<(), String>),
}

#[derive(Default)]
pub(crate) struct Toast {
    pub text: String,
    pub error: bool,
    pub until: Option<Instant>,
}

pub struct Screenshot {
    pub path: String,
    pub frames: u32,
    pub requested: bool,
    pub done: Arc<AtomicBool>,
}

pub struct CitadelApp {
    pub(crate) profile: Profile,
    pub(crate) tab: Tab,
    pub(crate) search: String,
    pub(crate) selected: HashSet<String>,
    pub(crate) filters_on: bool,
    filters_known: bool,
    filter_names: HashMap<u64, String>,
    pub(crate) elevated: bool,
    pub(crate) busy: bool,
    pending_apply: bool,
    jobs: Option<mpsc::Receiver<JobResult>>,
    pub(crate) services: Vec<sys::ServiceInfo>,
    pub(crate) uwp: Vec<sys::UwpInfo>,
    pub(crate) conns: Vec<sys::Conn>,
    pub(crate) conns_rx: Option<mpsc::Receiver<Vec<sys::Conn>>>,
    conns_at: Option<Instant>,
    pub(crate) log: VecDeque<LogRow>,
    pub(crate) notices: VecDeque<Notice>,
    last_notified: HashMap<String, i64>,
    seen_conns: HashSet<String>,
    pub(crate) confirm: Option<Confirm>,
    pub(crate) editor: Option<RuleEditor>,
    pub(crate) settings_open: bool,
    pub(crate) settings_page: usize,
    pub(crate) about_open: bool,
    pub(crate) toast: Toast,
    pub(crate) monitor: Option<wfp::Monitor>,
    pub(crate) monitor_error: Option<String>,
    dirty_at: Option<Instant>,
    last_tick: Instant,
    pub(crate) allow_close: bool,
    pub(crate) shot: Option<Screenshot>,
    pub(crate) blocklist: Vec<model::BlockEntry>,
    /// Each program's own icon, read from the file the first time it's shown.
    icons: HashMap<String, Option<egui::TextureHandle>>,
    /// The export window, or the password prompt of a protected import.
    pub(crate) transfer: Option<Transfer>,
    /// Tray, quick modes, lock, protection checks, traffic and their windows.
    pub(crate) fx: crate::features::Features,
}

/// State of the Export window / protected-import password prompt.
#[derive(Default)]
pub(crate) struct Transfer {
    pub export: bool,
    /// Bytes of the protected file being imported.
    pub data: Vec<u8>,
    pub readable: bool,
    pub password: String,
    pub confirm: String,
    /// Show the typed password instead of dots.
    pub show: bool,
    pub error: Option<String>,
}

impl CitadelApp {
    pub fn new(cc: &eframe::CreationContext<'_>, shot: Option<Screenshot>) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        theme::apply_style(&cc.egui_ctx);
        let profile = Profile::load();
        let elevated = sys::is_elevated();
        let (filters_on, filters_known, filter_names) = match wfp::installed() {
            Ok(m) => (!m.is_empty(), true, m),
            Err(_) => (profile.filters_on, false, HashMap::new()),
        };
        let mut monitor = None;
        let monitor_error;
        if shot.is_some() {
            monitor_error = Some("not started".to_string());
        } else if elevated {
            let wake = cc.egui_ctx.clone();
            // Many events in a burst share one repaint (a busy PC can produce thousands a second).
            wfp::set_waker(move || wake.request_repaint_after(Duration::from_millis(150)));
            match wfp::Monitor::start() {
                Ok(m) => {
                    monitor = Some(m);
                    monitor_error = None;
                }
                Err(e) => monitor_error = Some(e),
            }
        } else {
            monitor_error = Some("administrator rights are needed".into());
        }
        crate::activity::note(format!(
            "Citadel {} started. Administrator: {elevated}. Filters on: {filters_on} ({} filters). Packet watch: {}.",
            env!("CARGO_PKG_VERSION"),
            filter_names.len(),
            if monitor.is_some() { "on".to_string() } else { format!("off ({})", monitor_error.as_deref().unwrap_or("?")) }
        ));
        let mut app = CitadelApp {
            profile,
            tab: Tab::Apps,
            search: String::new(),
            selected: HashSet::new(),
            filters_on,
            filters_known,
            filter_names,
            elevated,
            busy: false,
            pending_apply: false,
            jobs: None,
            services: sys::list_services(),
            uwp: sys::list_uwp(),
            conns: vec![],
            conns_rx: None,
            conns_at: None,
            log: VecDeque::new(),
            notices: VecDeque::new(),
            last_notified: HashMap::new(),
            seen_conns: HashSet::new(),
            confirm: None,
            editor: None,
            settings_open: false,
            settings_page: 0,
            about_open: false,
            toast: Toast::default(),
            monitor,
            monitor_error,
            dirty_at: None,
            last_tick: Instant::now(),
            allow_close: false,
            shot,
            blocklist: model::blocklist(),
            icons: HashMap::new(),
            transfer: None,
            fx: Default::default(),
        };
        app.apply_theme(&cc.egui_ctx);
        app.features_init(&cc.egui_ctx);
        // Filters installed by an older version may still contain an "allow every app" rule:
        // re-apply once so Windows drops it.
        if app.shot.is_none() && app.elevated && app.filters_on {
            let bad: Vec<String> = app
                .profile
                .user_rules
                .iter()
                .filter(|r| r.allows_everything())
                .map(|r| format!("User rule: {}", r.name))
                .collect();
            if app.filter_names.values().any(|n| bad.contains(n)) {
                app.apply();
                app.say("An \"allow every app\" rule was switching blocking off — it is now ignored and filters were re-applied.", true);
            }
        }
        // Testing aid: a screenshot can start on another tab (CITADEL_TAB=blocklist, traffic, …).
        if app.shot.is_some() {
            if let Ok(t) = std::env::var("CITADEL_TAB") {
                if let Some((tab, _)) = TABS.iter().find(|(_, n)| n.to_lowercase().starts_with(&t.to_lowercase())) {
                    app.tab = *tab;
                }
            }
            // CITADEL_SELECT=first (or part of a path) selects one app, so the detail panel shows.
            if let Ok(q) = std::env::var("CITADEL_SELECT") {
                let q = q.trim().to_lowercase();
                if !q.is_empty() {
                    let mut names: Vec<(String, String)> = app
                        .profile
                        .apps
                        .iter()
                        .filter(|a| a.kind() == AppKind::File)
                        .map(|a| (a.file_name().to_lowercase(), a.path.clone()))
                        .collect();
                    names.sort();
                    let pick = if q == "first" {
                        names.first()
                    } else {
                        names.iter().find(|(_, p)| p.to_lowercase().contains(&q))
                    };
                    if let Some((_, path)) = pick {
                        app.selected.insert(path.clone());
                    }
                }
            }
            // CITADEL_SETTINGS=filtering (a page name, or its first letters) opens the Settings window on that page.
            if let Ok(q) = std::env::var("CITADEL_SETTINGS") {
                let pages = ["general", "filtering", "blocklist", "notifications", "packets log", "protection"];
                if let Some(i) = pages.iter().position(|n| n.starts_with(&q.trim().to_lowercase())) {
                    app.settings_page = i;
                    app.settings_open = true;
                }
            }
        }
        if app.shot.is_none() {
            let _ = app.profile.save();
        }
        app
    }

    pub(crate) fn apply_theme(&self, ctx: &egui::Context) {
        ctx.options_mut(|o| o.zoom_with_keyboard = false);
        ctx.set_zoom_factor(self.profile.settings.zoom.clamp(ZOOM_MIN, ZOOM_MAX));
        ctx.set_theme(match self.profile.settings.dark_theme {
            None => egui::ThemePreference::System,
            Some(true) => egui::ThemePreference::Dark,
            Some(false) => egui::ThemePreference::Light,
        });
        if self.shot.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(if self.profile.settings.always_on_top {
                egui::WindowLevel::AlwaysOnTop
            } else {
                egui::WindowLevel::Normal
            }));
        }
    }

    /// How many filters Citadel installed last time (for tamper protection).
    pub(crate) fn fx_installed_count(&self) -> usize {
        self.filter_names.len()
    }

    pub(crate) fn changed(&mut self, reapply: bool) {
        self.dirty_at = Some(Instant::now());
        if reapply && self.filters_on {
            self.apply();
        }
    }

    pub(crate) fn say(&mut self, text: impl Into<String>, error: bool) {
        let text: String = text.into();
        crate::activity::note(format!("message{}: {text}", if error { " (error)" } else { "" }));
        self.toast = Toast {
            text,
            error,
            until: Some(Instant::now() + Duration::from_secs(if error { 8 } else { 4 })),
        };
    }

    // ------------------------------------------------------------ filters

    #[track_caller]
    pub(crate) fn apply(&mut self) {
        let from = std::panic::Location::caller();
        if self.shot.is_some() {
            return;
        }
        if !self.elevated {
            crate::activity::note(format!("apply: asked for from {}:{}, but Citadel has no administrator rights", from.file(), from.line()));
            self.confirm = Some(Confirm::NeedAdmin);
            return;
        }
        if self.busy {
            crate::activity::note(format!("apply: asked for from {}:{} while another update runs, so it waits", from.file(), from.line()));
            self.pending_apply = true;
            return;
        }
        self.busy = true;
        let mut profile = self.profile.clone();
        // The first switch-on in a run is a trial: temporary filters, and no start-up protection
        // (Windows keeps that across a restart), until the person confirms the network still works.
        if !self.filters_on && !self.fx.trial_kept && profile.settings.permanent && !crate::trial::active() {
            self.fx.trial_pending = true;
        }
        if self.fx.trial_pending || crate::trial::active() {
            profile.settings.permanent = false;
            profile.settings.boottime = false;
        }
        crate::activity::note(format!(
            "apply: starting, asked for from {}:{}. Filters on now: {}. Trial: {}. Permanent: {}. Start-up protection: {}.",
            from.file(),
            from.line(),
            self.filters_on,
            self.fx.trial_pending || crate::trial::active(),
            profile.settings.permanent,
            profile.settings.boottime
        ));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let r = wfp::install(&profile);
            let what = match &r {
                Ok(rep) => format!("{} filters installed, {} skipped", rep.installed, rep.skipped.len()),
                Err(e) => format!("failed: {e}"),
            };
            crate::activity::note(format!("apply: finished after {} ms: {what}", t0.elapsed().as_millis()));
            let _ = tx.send(JobResult::Installed(r));
        });
        self.jobs = Some(rx);
    }

    #[track_caller]
    pub(crate) fn remove_filters(&mut self) {
        let from = std::panic::Location::caller();
        if !self.elevated {
            self.confirm = Some(Confirm::NeedAdmin);
            return;
        }
        crate::activity::note(format!("remove: starting, asked for from {}:{}", from.file(), from.line()));
        self.busy = true;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let r = wfp::uninstall();
            let what = match &r {
                Ok(()) => "filters removed".to_string(),
                Err(e) => format!("failed: {e}"),
            };
            crate::activity::note(format!("remove: finished after {} ms: {what}", t0.elapsed().as_millis()));
            let _ = tx.send(JobResult::Removed(r));
        });
        self.jobs = Some(rx);
    }

    fn poll_jobs(&mut self) {
        let Some(rx) = &self.jobs else { return };
        let Ok(res) = rx.try_recv() else { return };
        self.jobs = None;
        self.busy = false;
        match res {
            JobResult::Installed(Ok(rep)) => {
                self.filters_on = true;
                self.filters_known = true;
                self.filter_names = rep.names;
                self.profile.filters_on = true;
                self.fx.applied_sig.clear();
                self.fx.apply_error = None;
                if self.fx.trial_pending {
                    // Start the countdown, and bring the window forward so the question is seen.
                    self.fx.trial_pending = false;
                    crate::trial::begin();
                    self.fx.trial_started = Some(Instant::now());
                    crate::activity::note(format!("trial: started, {} seconds to answer", crate::trial::TRIAL_SECS));
                    self.fx.raise_pending = true;
                }
                if rep.skipped.is_empty() {
                    self.say(format!("Filters are enabled ({} filters).", rep.installed), false);
                } else {
                    self.say(
                        format!(
                            "Filters are enabled ({} filters). Skipped because their apps weren't found: {}",
                            rep.installed,
                            rep.skipped.join(", ")
                        ),
                        false,
                    );
                }
                self.dirty_at = Some(Instant::now());
            }
            JobResult::Installed(Err(e)) => {
                self.fx.trial_pending = false;
                self.say(format!("Couldn't apply filters: {e}"), true);
                self.fx.apply_error = Some(e);
            }
            JobResult::Removed(Ok(())) => {
                crate::trial::end();
                self.fx.trial_started = None;
                self.filters_on = false;
                self.filters_known = true;
                self.filter_names.clear();
                self.profile.filters_on = false;
                self.say("Filters are disabled. Network access is back to normal.", false);
                self.dirty_at = Some(Instant::now());
            }
            JobResult::Removed(Err(e)) => self.say(format!("Couldn't remove filters: {e}"), true),
        }
        // The trial timer switched the filters off while this update was running: undo it.
        if std::mem::take(&mut self.fx.trial_remove_after_job) && self.filters_on {
            self.pending_apply = false;
            self.remove_filters();
            return;
        }
        if self.pending_apply && self.filters_on {
            self.pending_apply = false;
            self.apply();
        }
    }

    // ------------------------------------------------------------ background work

    /// Makes text (and everything with it) bigger or smaller, and remembers it.
    pub(crate) fn set_zoom(&mut self, ctx: &egui::Context, zoom: f32) {
        let z = (zoom * 20.0).round() / 20.0;
        self.profile.settings.zoom = z.clamp(ZOOM_MIN, ZOOM_MAX);
        ctx.set_zoom_factor(self.profile.settings.zoom);
        self.changed(false);
    }

    fn zoom_keys(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};
        let z = self.profile.settings.zoom;
        let (bigger, smaller, reset) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::COMMAND, Key::Plus) || i.consume_key(Modifiers::COMMAND, Key::Equals),
                i.consume_key(Modifiers::COMMAND, Key::Minus),
                i.consume_key(Modifiers::COMMAND, Key::Num0),
            )
        });
        if bigger {
            self.set_zoom(ctx, z + ZOOM_STEP);
        } else if smaller {
            self.set_zoom(ctx, z - ZOOM_STEP);
        } else if reset {
            self.set_zoom(ctx, 1.0);
        }
    }

    /// The safe trial ran out of time: the timer itself has already removed the filters.
    fn trial_tick(&mut self) {
        if !crate::trial::take_expired() {
            return;
        }
        self.fx.trial_started = None;
        crate::activity::note("trial: ran out of time, the window now shows the filters as off");
        if self.busy {
            // An update is still running: it is undone as soon as it is finished.
            self.fx.trial_remove_after_job = true;
        }
        self.filters_on = false;
        self.filters_known = true;
        self.filter_names.clear();
        self.profile.filters_on = false;
        self.dirty_at = Some(Instant::now());
        self.write_diagnostics("The filters were switched on as a trial and nobody answered within 60 seconds, so they were switched off again.");
        self.say("The filters were switched off again: nobody confirmed the trial. Nothing was kept.", true);
    }

    /// Packet watch safety valve. When blocked connections keep coming at a flood rate, Windows' own
    /// firewall service is kept busy by the events whether Citadel skips them or not. So Citadel
    /// stops listening, switches Windows' event collection off, and listens again after a while.
    fn watch_valve(&mut self) {
        if self.monitor.is_some() && wfp::flood_tripped() {
            self.monitor = None;
            let off = wfp::set_collect(false);
            crate::activity::note(format!("packet watch: stopped after a flood (busiest second {}). Windows' event collection off: {off:?}", wfp::peak_rate()));
            self.fx.floods += 1;
            let wait = match self.fx.floods {
                1 => 60,
                2 => 600,
                _ => 0,
            };
            self.fx.watch_resume_at = if wait > 0 { Some(Instant::now() + Duration::from_secs(wait)) } else { None };
            let msg = if wait > 0 {
                format!("Very many connections were blocked every second. Citadel stopped watching packets to keep the PC responsive and listens again in {wait} seconds.")
            } else {
                "Very many connections were blocked every second. Citadel stopped watching packets until it is restarted.".to_string()
            };
            self.monitor_error = Some(msg.clone());
            self.write_diagnostics(&format!(
                "Blocked connections came in at a flood rate for several seconds in a row (busiest second: {}). Packet watch was stopped.",
                wfp::peak_rate()
            ));
            self.say(msg, true);
            return;
        }
        if self.monitor.is_none() {
            if let Some(t) = self.fx.watch_resume_at {
                if Instant::now() >= t {
                    self.fx.watch_resume_at = None;
                    wfp::reset_flood();
                    match wfp::Monitor::start() {
                        Ok(m) => {
                            crate::activity::note("packet watch: listening again after the pause");
                            self.monitor = Some(m);
                            self.monitor_error = None;
                        }
                        Err(e) => {
                            crate::activity::note(format!("packet watch: could not start again: {e}"));
                            self.monitor_error = Some(e);
                        }
                    }
                }
            }
        }
    }

    /// Fills the activity log with what is going on: the blocked-connection rate when it is high,
    /// a sign of life every 15 seconds while filters are on, and any long gap between two frames
    /// of the window (a stuck window, or a stuck PC).
    fn activity_tick(&mut self) {
        let now = Instant::now();
        let live = self.filters_on || crate::trial::active();
        if let Some(prev) = self.fx.activity_frame {
            let gap = now.duration_since(prev);
            if live && gap > Duration::from_secs(3) {
                crate::activity::note(format!("stall: {:.1} seconds passed between two frames of the window (stuck, minimised or hidden)", gap.as_secs_f32()));
            }
        }
        self.fx.activity_frame = Some(now);

        let sample_due = self.fx.activity_rate_at.map(|t| now.duration_since(t) >= Duration::from_secs(1)).unwrap_or(true);
        if sample_due {
            let total = wfp::total_events();
            if let Some(t) = self.fx.activity_rate_at {
                let secs = now.duration_since(t).as_secs_f64().max(0.001);
                let rate = (total.saturating_sub(self.fx.activity_total) as f64 / secs) as u64;
                if rate >= 100 {
                    crate::activity::note(format!("blocked connections: {rate} a second"));
                    self.fx.activity_hot = true;
                } else if self.fx.activity_hot {
                    self.fx.activity_hot = false;
                    crate::activity::note("blocked connections: back below 100 a second");
                }
            }
            self.fx.activity_total = total;
            self.fx.activity_rate_at = Some(now);
        }

        let beat_due = self.fx.activity_beat.map(|t| now.duration_since(t) >= Duration::from_secs(15)).unwrap_or(true);
        if live && beat_due {
            self.fx.activity_beat = Some(now);
            crate::activity::note(format!(
                "alive: filters {}, {} installed, packet watch {}, {} blocked connections seen in total, {} skipped",
                if self.filters_on { "on" } else { "off (trial)" },
                self.filter_names.len(),
                if self.monitor.is_some() { "on" } else { "off" },
                wfp::total_events(),
                wfp::skipped_events()
            ));
        }
    }

    /// Writes what Citadel knows about a problem to `diagnostics.txt` in its data folder, so it can
    /// be read afterwards (a PC that was too busy to look at is the usual reason).
    pub(crate) fn write_diagnostics(&self, reason: &str) {
        use std::fmt::Write as _;
        let mut t = String::new();
        let _ = writeln!(t, "=== Citadel {} - {} ===", env!("CARGO_PKG_VERSION"), fmt_time(model::now()));
        let _ = writeln!(t, "What happened: {reason}");
        let s = &self.profile.settings;
        let _ = writeln!(
            t,
            "Filters on: {}. Citadel filters installed: {}. Quick mode: {}. Permanent filters: {}. Start-up protection: {}.",
            self.filters_on,
            self.filter_names.len(),
            s.mode,
            s.permanent,
            s.boottime
        );
        let _ = writeln!(
            t,
            "Blocked connections: busiest second {}, skipped because of the limit {}. Packet watch: {}.",
            wfp::peak_rate(),
            wfp::skipped_events(),
            if self.monitor.is_some() { "on" } else { "off" }
        );
        let mut count: HashMap<&str, usize> = HashMap::new();
        for r in self.log.iter().filter(|r| !r.allowed) {
            *count.entry(r.path.as_str()).or_default() += 1;
        }
        let mut top: Vec<(&str, usize)> = count.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let _ = writeln!(t, "Programs blocked most in the packets log (the newest {} rows):", self.log.len());
        for (path, n) in top.into_iter().take(12) {
            let _ = writeln!(t, "  {n:>5}  {}", if path.is_empty() { "(no program name)" } else { path });
        }
        let _ = writeln!(t);
        let file = model::data_dir().join("diagnostics.txt");
        let too_big = std::fs::metadata(&file).map(|m| m.len() > 200_000).unwrap_or(false);
        let mut open = std::fs::OpenOptions::new();
        open.create(true);
        if too_big {
            open.write(true).truncate(true);
        } else {
            open.append(true);
        }
        if let Ok(mut f) = open.open(&file) {
            let _ = f.write_all(t.as_bytes());
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        self.poll_jobs();
        self.trial_tick();
        self.watch_valve();
        self.activity_tick();
        self.zoom_keys(ctx);

        if self.last_tick.elapsed() >= Duration::from_secs(1) {
            self.last_tick = Instant::now();
            let now = model::now();
            let mut expired = vec![];
            for a in self.profile.apps.iter_mut() {
                if let Some(t) = a.timer_end {
                    if t <= now {
                        a.timer_end = None;
                        a.enabled = false;
                        expired.push(a.file_name());
                    }
                }
            }
            if !expired.is_empty() {
                self.say(format!("Timer for application has been expired: {}", expired.join(", ")), false);
                self.changed(true);
            }
        }

        // While a right-click menu is open, new packets wait so the rows don't shift under it.
        if self.monitor.is_some() && !egui::Popup::is_any_open(ctx) {
            for e in wfp::take_events() {
                self.on_drop(e);
            }
        }
        // Thousands of blocked connections a second: some are skipped (see wfp::MAX_EVENTS_PER_SEC).
        // Say so now and then, so a log that looks thin isn't taken for a quiet network.
        if self.monitor.is_some() {
            let skipped = wfp::skipped_events();
            if skipped > self.fx.skipped_seen {
                self.fx.skipped_seen = skipped;
                let due = self.fx.skipped_note_at.map(|t| t.elapsed() > Duration::from_secs(60)).unwrap_or(true);
                if due {
                    self.fx.skipped_note_at = Some(Instant::now());
                    self.say(
                        "Very many connections are being blocked every second. Some are skipped and not listed in the log. See which app is behind it in the log.",
                        true,
                    );
                }
            }
        }

        if let Some(rx) = &self.conns_rx {
            if let Ok(c) = rx.try_recv() {
                self.conns = c;
                self.conns_rx = None;
                self.learn_from_connections();
                self.log_allowed_from_connections();
            }
        }
        let learning = self.profile.settings.mode == 3 && self.filters_on;
        let want_allowed = self.profile.settings.log_allowed;
        if (self.tab == Tab::Connections || learning || want_allowed)
            && self.conns_rx.is_none()
            && self.conns_at.map(|t| t.elapsed() > Duration::from_secs(if learning { 1 } else { 3 })).unwrap_or(true)
        {
            self.refresh_connections();
        }

        if let Some(t) = self.dirty_at {
            if t.elapsed() > Duration::from_millis(400) {
                self.dirty_at = None;
                if self.shot.is_none() {
                    if let Err(e) = self.profile.save() {
                        self.say(format!("Couldn't save settings: {e}"), true);
                    }
                }
            }
        }
        if self.monitor.is_some() || self.busy || self.tab == Tab::Connections {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    pub(crate) fn refresh_connections(&mut self) {
        self.conns_at = Some(Instant::now());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(sys::connections());
        });
        self.conns_rx = Some(rx);
    }

    /// Called when "Show allowed connections" is switched: starts from a clean slate.
    pub(crate) fn apply_log_allowed(&mut self) {
        self.seen_conns.clear();
        self.conns_at = None;
    }

    /// Lists connections that are open right now (so Windows let them through) as "Allowed" rows,
    /// once each. Reads the connection table, so it needs no Windows audit setting.
    fn log_allowed_from_connections(&mut self) {
        if !self.profile.settings.log_allowed {
            self.seen_conns.clear();
            return;
        }
        let mut keys = HashSet::new();
        let mut fresh: Vec<wfp::DropEvent> = vec![];
        for c in &self.conns {
            if c.protocol != "TCP" || c.state != "Established" || c.path.is_empty() {
                continue;
            }
            let (rip, rport) = c.remote.rsplit_once(':').unwrap_or(("", "0"));
            let rip = rip.trim_matches(['[', ']']);
            if rip.is_empty() || rip.starts_with("127.") || rip == "::1" {
                continue;
            }
            let key = format!("{}|{}|{}|{}", c.protocol, c.local, c.remote, c.pid);
            if !self.seen_conns.contains(&key) {
                let lport = c.local.rsplit_once(':').map(|x| x.1).unwrap_or("");
                let inbound = self.conns.iter().any(|l| {
                    l.state == "Listening" && l.pid == c.pid && l.local.rsplit_once(':').map(|x| x.1) == Some(lport)
                });
                fresh.push(wfp::DropEvent {
                    time: model::now(),
                    path: c.path.clone(),
                    local: c.local.clone(),
                    remote: c.remote.clone(),
                    remote_ip: rip.to_string(),
                    remote_port: rport.parse().unwrap_or(0),
                    protocol: 6,
                    filter_id: 0,
                    inbound,
                    allowed: true,
                });
            }
            keys.insert(key);
        }
        self.seen_conns = keys;
        for e in fresh {
            self.on_drop(e);
        }
    }

    fn on_drop(&mut self, e: wfp::DropEvent) {
        let filter = if e.allowed {
            "Open connection".to_string()
        } else {
            self.filter_names
                .get(&e.filter_id)
                .cloned()
                .unwrap_or_else(|| "Other filter (not Citadel)".into())
        };
        // The same app hitting the same address again within two seconds is one row, not a flood.
        if let Some(f) = self.log.front() {
            if f.path == e.path
                && f.remote == e.remote
                && f.filter == filter
                && f.inbound == e.inbound
                && f.allowed == e.allowed
                && (e.time - f.time).abs() <= 2
            {
                return;
            }
        }
        let ours = self.filter_names.contains_key(&e.filter_id);
        let s = &self.profile.settings;
        if s.log_enabled {
            write_log_line(&e, &filter, s.log_size_kb, s.encrypt_log);
        }
        self.log.push_front(LogRow {
            time: e.time,
            path: e.path.clone(),
            local: e.local.clone(),
            remote: e.remote.clone(),
            protocol: e.protocol,
            filter: filter.clone(),
            inbound: e.inbound,
            allowed: e.allowed,
        });
        self.log.truncate(2000);
        if e.allowed {
            return;
        }

        // Notify only for apps stopped by the "block everything else" filter.
        if !ours || !filter.starts_with("Block outbound") || e.path.is_empty() || e.path == "System" {
            return;
        }
        if self.profile.find_app_for(&e.path).is_none() {
            self.profile.add_app(&e.path);
            self.dirty_at = Some(Instant::now());
        }
        let idx = self.profile.find_app_for(&e.path).unwrap();
        let s = &self.profile.settings;
        if !s.notifications || self.profile.apps[idx].no_notify {
            return;
        }
        if s.notifications_fullscreen_silent && sys::busy_fullscreen() {
            return;
        }
        let key = e.path.to_lowercase();
        let now = model::now();
        if let Some(&t) = self.last_notified.get(&key) {
            if now - t < s.notifications_timeout as i64 {
                return;
            }
        }
        if self.notices.iter().any(|n| n.path.eq_ignore_ascii_case(&e.path)) {
            return;
        }
        self.last_notified.insert(key, now);
        if s.notifications_sound {
            sys::beep();
        }
        self.notices.push_back(Notice {
            path: e.path,
            remote: e.remote_ip,
            port: e.remote_port,
            protocol: e.protocol,
            inbound: e.inbound,
            time: e.time,
        });
        if self.profile.settings.notifications_raise {
            self.fx.raise_pending = true;
        }
    }

    // ------------------------------------------------------------ app helpers

    pub(crate) fn set_app(&mut self, path: &str, allow: bool) {
        let i = self.profile.add_app(path);
        self.profile.apps[i].enabled = allow;
        if !allow {
            self.profile.apps[i].timer_end = None;
        }
        self.changed(true);
    }

    pub(crate) fn set_timer(&mut self, path: &str, secs: i64) {
        let i = self.profile.add_app(path);
        self.profile.apps[i].enabled = true;
        self.profile.apps[i].timer_end = Some(model::now() + secs);
        self.changed(true);
    }

    pub(crate) fn add_app_dialog(&mut self) {
        if let Some(p) = sys::file_dialog(false, "Add app", "Programs (*.exe)|*.exe|All files (*.*)|*.*", "exe") {
            let i = self.profile.add_app(&p);
            self.selected = [self.profile.apps[i].path.clone()].into();
            self.tab = Tab::Apps;
            self.changed(false);
        }
    }

    pub(crate) fn display_name(&self, path: &str) -> String {
        match model::app_kind(path) {
            AppKind::Service => self
                .services
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(path))
                .map(|s| s.display.clone())
                .unwrap_or_else(|| path.to_string()),
            AppKind::Uwp => self
                .uwp
                .iter()
                .find(|u| u.sid == path)
                .map(|u| u.name.clone())
                .unwrap_or_else(|| path.to_string()),
            AppKind::System => "System".into(),
            AppKind::File => {
                if self.profile.settings.show_filenames {
                    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
                } else {
                    path.to_string()
                }
            }
        }
    }

    /// Reads icons for these programs, a few per frame so the window stays smooth.
    pub(crate) fn load_icons<'a>(&mut self, ctx: &egui::Context, paths: impl IntoIterator<Item = &'a str>) {
        let mut loaded = 0;
        for path in paths {
            let key = path.to_lowercase();
            if self.icons.contains_key(&key) {
                continue;
            }
            if loaded >= 12 {
                ctx.request_repaint();
                break;
            }
            loaded += 1;
            let tex = if model::app_kind(path) == AppKind::File {
                sys::file_icon(path).map(|(w, h, px)| {
                    ctx.load_texture(
                        format!("icon:{key}"),
                        egui::ColorImage::from_rgba_unmultiplied([w, h], &px),
                        egui::TextureOptions::LINEAR,
                    )
                })
            } else {
                None
            };
            self.icons.insert(key, tex);
        }
    }

    /// The program's icon, or a small lettered badge when it has none.
    pub(crate) fn app_icon(&self, ui: &mut Ui, p: &Pal, path: &str) {
        // Traffic that belongs to Windows itself (the kernel, or no app at all) gets a Windows logo.
        if path.is_empty() || path.eq_ignore_ascii_case("System") {
            windows_logo(ui);
            return;
        }
        match self.icons.get(&path.to_lowercase()) {
            Some(Some(tex)) => {
                ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(tex.id(), Vec2::splat(18.0))));
            }
            _ => app_badge(ui, p, model::app_kind(path)),
        }
    }

    pub(crate) fn matches(&self, texts: &[&str]) -> bool {
        let q = self.search.trim().to_lowercase();
        q.is_empty() || texts.iter().any(|t| t.to_lowercase().contains(&q))
    }

    pub(crate) fn new_rule_for(&mut self, path: Option<&str>, remote: &str) {
        let mut r = Rule::new();
        if let Some(p) = path {
            r.apps.push(p.to_string());
            r.name = format!("{} rule", self.display_name(p));
        } else {
            r.name = "New rule".into();
        }
        r.remote = remote.to_string();
        self.editor = Some(RuleEditor {
            original: None,
            system: false,
            rule: r,
            error: None,
            app_search: String::new(),
            open: true,
        });
    }

    pub(crate) fn edit_rule(&mut self, name: &str, system: bool) {
        let rule = if system {
            self.profile.system_rules().into_iter().find(|r| r.name == name)
        } else {
            self.profile.user_rules.iter().find(|r| r.name == name).cloned()
        };
        if let Some(rule) = rule {
            self.editor = Some(RuleEditor {
                original: Some(name.to_string()),
                system,
                rule,
                error: None,
                app_search: String::new(),
                open: true,
            });
        }
    }
}

fn write_log_line(e: &wfp::DropEvent, filter: &str, limit_kb: u32, encrypt: bool) {
    let path = model::log_path();
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    // The log is cleared when it reaches its size limit.
    if limit_kb > 0 {
        if let Ok(m) = std::fs::metadata(&path) {
            if m.len() >= limit_kb as u64 * 1024 {
                let _ = std::fs::write(&path, b"");
            }
        }
    }
    let name = e.path.rsplit('\\').next().unwrap_or("");
    let (la, lp) = e.local.rsplit_once(':').unwrap_or((&e.local, ""));
    let (ra, rp) = e.remote.rsplit_once(':').unwrap_or((&e.remote, ""));
    let line = format!(
        "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"#{}\",\"{}\",\"{}\",\"{}\"\r\n",
        fmt_time(e.time),
        name,
        e.path,
        la,
        lp,
        ra,
        rp,
        model::protocol_label(e.protocol),
        filter,
        e.filter_id,
        if e.inbound { "Inbound" } else { "Outbound" },
        if e.allowed { "Allowed" } else { "Blocked" },
        if e.local.starts_with('[') { "IPv6" } else { "IPv4" },
    );
    // An encrypted log never falls back to plain text: if Windows can't encrypt a line, it is skipped.
    let line = if encrypt {
        match sys::seal_log_line(line.trim_end()) {
            Some(s) => format!("{s}\r\n"),
            None => return,
        }
    } else {
        line
    };
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub(crate) fn fmt_time(t: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(t, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// "18 Dec 2026, 21:57"
pub(crate) fn fmt_long(t: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(t, 0)
        .single()
        .map(|d| d.format("%-d %b %Y, %H:%M").to_string())
        .unwrap_or_default()
}

pub(crate) fn fmt_left(secs: i64) -> String {
    if secs <= 0 {
        return "—".into();
    }
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else {
        format!("{m}m {s:02}s")
    }
}

fn kind_color(p: &Pal, k: AppKind) -> Color32 {
    match k {
        AppKind::File => p.accent,
        AppKind::Service => Color32::from_rgb(0x8b, 0x5c, 0xf6),
        AppKind::Uwp => Color32::from_rgb(0x0e, 0xa5, 0xe9),
        AppKind::System => p.warn,
    }
}

/// A small four-pane Windows logo for traffic that belongs to Windows itself.
pub(crate) fn windows_logo(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 18.0), Sense::hover());
    let c = Color32::from_rgb(0x2f, 0xa8, 0xe0);
    let inner = r.shrink(2.5);
    let half = inner.width() / 2.0;
    for (dx, dy) in [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0), (1.0, 1.0)] {
        let min = inner.min + Vec2::new(dx * half, dy * half);
        let pane = egui::Rect::from_min_size(min, Vec2::splat(half - 1.0));
        ui.painter().rect_filled(pane, CornerRadius::same(1), c);
    }
}

/// How a log entry's app is named: Windows traffic without a program gets a clear name.
pub(crate) fn log_app_name(path: &str) -> (String, String) {
    if path.is_empty() {
        (
            "Windows (no app)".into(),
            "Traffic from Windows' own network stack, such as ping and ICMP error messages — not a program.".into(),
        )
    } else if path.eq_ignore_ascii_case("System") {
        ("System (Windows)".into(), "The Windows kernel: file sharing, network discovery and drivers.".into())
    } else {
        (path.rsplit('\\').next().unwrap_or(path).to_string(), path.to_string())
    }
}

pub(crate) fn app_badge(ui: &mut Ui, p: &Pal, kind: AppKind) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 18.0), Sense::hover());
    let c = kind_color(p, kind);
    ui.painter().rect_filled(r.shrink(1.0), CornerRadius::same(4), c.gamma_multiply(0.18));
    let letter = match kind {
        AppKind::File => "A",
        AppKind::Service => "S",
        AppKind::Uwp => "U",
        AppKind::System => "K",
    };
    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, letter, semibold(10.5), c);
}

pub(crate) fn header_cells(h: &mut egui_extras::TableRow<'_, '_>, p: &Pal, titles: &[&str]) {
    for t in titles {
        h.col(|ui| {
            ui.label(RichText::new(crate::i18n::t(t)).font(semibold(12.5)).color(p.muted));
        });
    }
}

/// Table heading row whose labels sort the list when clicked: A–Z, then Z–A, then the normal
/// order. `nosort` lists columns that can't be sorted; an empty title is the tick-box column.
pub(crate) fn sort_header(
    h: &mut egui_extras::TableRow<'_, '_>,
    p: &Pal,
    titles: &[&str],
    nosort: &[usize],
    sort: &mut Option<(usize, bool)>,
) {
    for (c, t) in titles.iter().enumerate() {
        h.col(|ui| {
            let arrow = match *sort {
                Some((sc, true)) if sc == c => " ▲",
                Some((sc, false)) if sc == c => " ▼",
                _ => "",
            };
            let text = if t.is_empty() { "✔".to_string() } else { crate::i18n::t(t) };
            let label = RichText::new(format!("{text}{arrow}")).font(semibold(12.5)).color(p.muted);
            if nosort.contains(&c) {
                ui.label(label);
                return;
            }
            let r = ui
                .add(egui::Label::new(label).sense(Sense::click()))
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text("Click to sort A–Z, again for Z–A, a third time for the normal order");
            if r.clicked() {
                *sort = match *sort {
                    Some((sc, true)) if sc == c => Some((c, false)),
                    Some((sc, false)) if sc == c => None,
                    _ => Some((c, true)),
                };
            }
        });
    }
}

pub(crate) fn table<'a>(ui: &'a mut Ui, id: &str, click: bool) -> TableBuilder<'a> {
    let t = TableBuilder::new(ui)
        .id_salt(id)
        .striped(true)
        .resizable(true)
        .cell_layout(Layout::left_to_right(Align::Center));
    if click {
        t.sense(Sense::click())
    } else {
        t
    }
}

pub(crate) fn col(w: f32) -> Column {
    Column::initial(w).at_least(40.0).clip(true)
}

pub(crate) enum Act {
    Toggle(String, bool),
    Select(String, bool),
    Timer(String, i64),
    NoNotify(String, bool),
    NewRule(Option<String>, String),
    EditRule(String, bool),
    ToggleRule(String, bool, bool),
    Delete(Vec<String>),
    DeleteRules(Vec<String>),
    Open(String),
    Copy(String),
    AddApp(String),
    ShowInList(String),
    LanOnly(String, bool),
    Generalize(String),
    EditPath(String),
    UploadLimit(String),
    CheckAccess(String),
}

impl eframe::App for CitadelApp {
    /// Runs before every frame, and also while the window is hidden in the tray.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
        // A new blocked app while Citadel is minimised or in the tray: bring it forward so the
        // decision pop-up can be seen (a sound alone is easy to miss).
        if self.fx.raise_pending {
            self.fx.raise_pending = false;
            let away = self.fx.in_tray.load(Ordering::Relaxed) || ctx.input(|i| i.viewport().minimized == Some(true));
            if away {
                self.show_window(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
            }
        }
        self.features_logic(ctx);
        // Started by the start-up task (--tray): sit in the tray, not on screen.
        if self.fx.tray_start.is_none() {
            self.fx.tray_start = Some(std::env::args().any(|a| a == "--tray"));
        }
        if self.fx.tray_start == Some(true) && self.fx.tray.is_some() {
            self.fx.tray_start = Some(false);
            self.hide_to_tray(ctx);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = theme::pal(ui.visuals().dark_mode);

        self.close_guard(&ctx);
        self.menu_bar(ui, &p);
        self.header(ui, &p);
        self.lock_banner(ui, &p);
        crate::i18n::set(&self.profile.settings.language);
        self.update_banner(ui, &p);
        self.status_bar(ui, &p);
        self.tab_bar(ui, &p);
        if self.tab == Tab::Apps {
            self.app_detail(ui, &p);
        }
        let locked = self.locked();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(14, 10)))
            .show(ui, |ui| {
                ui.add_enabled_ui(!locked, |ui| self.body(ui, &p));
            });

        self.features_windows(&ctx, &p);
        self.notice_window(&ctx, &p);
        self.rule_editor(&ctx, &p);
        self.settings_window(&ctx, &p);
        self.about_window(&ctx, &p);
        self.transfer_window(&ctx, &p);
        self.confirm_dialog(&ctx, &p);
        self.trial_dialog(&ctx, &p);
        self.toast_view(&ctx, &p);
        self.screenshot(&ctx);
    }
}

impl CitadelApp {
    fn screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &mut self.shot else { return };
        ctx.request_repaint();
        shot.frames += 1;
        if shot.done.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if shot.frames >= 120 && !shot.requested {
            shot.requested = true;
            let path = shot.path.clone();
            let done = shot.done.clone();
            ctx.request_screenshot(move |img| {
                let [w, h] = img.size;
                let mut buf = Vec::with_capacity(w * h * 4);
                for px in &img.pixels {
                    buf.extend_from_slice(&px.to_srgba_unmultiplied());
                }
                if let Some(d) = std::path::Path::new(&path).parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                if let Some(im) = image::RgbaImage::from_raw(w as u32, h as u32, buf) {
                    let _ = im.save(&path);
                }
                done.store(true, Ordering::SeqCst);
            });
        }
    }

    fn close_guard(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) {
            crate::activity::note(format!("window: close requested (really quitting: {}, trial running: {})", self.allow_close, crate::trial::active()));
        }
        // Quitting while the safe trial runs: take the trial filters out first. Nobody would be left
        // to confirm them, and they would stay until the next restart.
        if ctx.input(|i| i.viewport().close_requested()) && self.allow_close && crate::trial::end() {
            let _ = wfp::uninstall();
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.shot.is_none() {
            // The window's X hides Citadel in the tray; File > Exit or the tray's Exit really quits.
            if !self.fx.quit && self.profile.settings.close_to_tray && self.fx.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.hide_to_tray(ctx);
                let _ = self.profile.save();
                return;
            }
            self.fx.quit = false;
            let s = &self.profile.settings;
            let timers = self.profile.apps.iter().any(|a| a.timer_end.is_some());
            if (self.filters_on && s.confirm_exit) || (timers && s.confirm_exit_timer) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.confirm = Some(Confirm::Exit);
            } else {
                if crate::trial::end() {
                    let _ = wfp::uninstall();
                }
                let _ = self.profile.save();
            }
        }
    }

    fn menu_bar(&mut self, ui: &mut Ui, p: &Pal) {
        let locked = self.locked();
        egui::Panel::top("menu")
            .frame(egui::Frame::new().fill(p.chrome).inner_margin(egui::Margin::symmetric(8, 2)))
            .show(ui, |ui| {
                egui::MenuBar::new().ui(ui, |ui| {
                    ui.menu_button("File", |ui| {
                        if locked {
                            ui.disable();
                        }
                        if ui.button(crate::i18n::t("Settings…")).clicked() {
                            self.settings_open = true;
                            ui.close();
                        }
                        ui.separator();
                        if ui.button(crate::i18n::t("Import profile…")).clicked() {
                            ui.close();
                            self.import_profile();
                        }
                        if ui
                            .button(crate::i18n::t("Export profile…"))
                            .on_hover_text("Saves a copy of your apps, rules and settings, protected by a password.")
                            .clicked()
                        {
                            ui.close();
                            self.export_profile();
                        }
                        ui.separator();
                        if ui.button(crate::i18n::t("Exit")).clicked() {
                            ui.close();
                            self.fx.quit = true;
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.menu_button("Edit", |ui| {
                        if locked {
                            ui.disable();
                        }
                        if ui.button(crate::i18n::t("Allow an open app…")).clicked() {
                            ui.close();
                            self.open_pick_window();
                        }
                        if ui.button(crate::i18n::t("Add app…")).clicked() {
                            ui.close();
                            self.add_app_dialog();
                        }
                        if ui.button(crate::i18n::t("Create rule…")).clicked() {
                            ui.close();
                            self.new_rule_for(None, "");
                        }
                        ui.separator();
                        if ui.button(crate::i18n::t("Purge unused apps")).clicked() {
                            ui.close();
                            self.confirm = Some(Confirm::PurgeUnused);
                        }
                        if ui.button(crate::i18n::t("Purge timers")).clicked() {
                            ui.close();
                            self.confirm = Some(Confirm::PurgeTimers);
                        }
                        ui.separator();
                        if ui.button(crate::i18n::t("Refresh")).clicked() {
                            ui.close();
                            self.services = sys::list_services();
                            self.uwp = sys::list_uwp();
                            self.refresh_connections();
                        }
                    });
                    ui.menu_button("View", |ui| {
                        let s = &mut self.profile.settings;
                        let mut ch = false;
                        ch |= crate::theme::check(ui, &mut s.show_filenames, crate::i18n::t("Show filenames only")).changed();
                        ch |= crate::theme::check(ui, &mut s.show_search_bar, crate::i18n::t("Show search bar")).changed();
                        ch |= crate::theme::check(ui, &mut s.always_on_top, crate::i18n::t("Always on top")).changed();
                        ui.separator();
                        ui.label(RichText::new(crate::i18n::t("Theme")).small().color(p.muted));
                        ch |= crate::theme::radio_value(ui, &mut s.dark_theme, None, "Follow Windows").changed();
                        ch |= crate::theme::radio_value(ui, &mut s.dark_theme, Some(false), "Light").changed();
                        ch |= crate::theme::radio_value(ui, &mut s.dark_theme, Some(true), "Dark").changed();
                        if ch {
                            self.apply_theme(ui.ctx());
                            self.changed(false);
                        }
                        ui.separator();
                        let z = self.profile.settings.zoom;
                        ui.menu_button(format!("Text size ({:.0}%)", z * 100.0), |ui| {
                            let ctx = ui.ctx().clone();
                            if ui.add(egui::Button::new(crate::i18n::t("Larger")).shortcut_text("Ctrl +")).clicked() {
                                self.set_zoom(&ctx, z + ZOOM_STEP);
                            }
                            if ui.add(egui::Button::new(crate::i18n::t("Smaller")).shortcut_text("Ctrl -")).clicked() {
                                self.set_zoom(&ctx, z - ZOOM_STEP);
                            }
                            if ui.add(egui::Button::new(crate::i18n::t("Reset")).shortcut_text("Ctrl 0")).clicked() {
                                self.set_zoom(&ctx, 1.0);
                            }
                            ui.separator();
                            for pct in [90, 100, 115, 130, 150, 175, 200] {
                                let v = pct as f32 / 100.0;
                                if crate::theme::radio(ui, (z - v).abs() < 0.01, format!("{pct}%")).clicked() {
                                    self.set_zoom(&ctx, v);
                                    ui.close();
                                }
                            }
                        });
                    });
                    ui.menu_button("Settings", |ui| {
                        if locked {
                            ui.disable();
                        }
                        let s = &mut self.profile.settings;
                        let mut ch = false;
                        ch |= crate::theme::check(ui, &mut s.block_outbound, crate::i18n::t("Block outbound connections for all")).changed();
                        ch |= crate::theme::check(ui, &mut s.block_inbound, crate::i18n::t("Block inbound connections for all")).changed();
                        ch |= crate::theme::check(ui, &mut s.allow_loopback, crate::i18n::t("Allow loopback connections for all")).changed();
                        ch |= crate::theme::check(ui, &mut s.allow_ipv6, crate::i18n::t("Allow IPv6 for all")).changed();
                        ui.separator();
                        for g in BlockGroup::ALL {
                            ui.menu_button(g.label(), |ui| {
                                let mut v = s.block_state(g);
                                for st in [0u8, 1, 2] {
                                    if crate::theme::radio_value(ui, &mut v, st, model::block_state_label(st)).clicked() {
                                        ch = true;
                                    }
                                }
                                s.set_block_state(g, v);
                            });
                        }
                        ui.separator();
                        ch |= crate::theme::check(ui, &mut s.internal_rules_disabled, crate::i18n::t("Turn off system rules")).changed();
                        ch |= crate::theme::check(ui, &mut s.notifications, crate::i18n::t("Enable notifications")).changed();
                        ch |= crate::theme::check(ui, &mut s.log_enabled, crate::i18n::t("Log blocked packets to a file")).changed();
                        if ch {
                            self.changed(true);
                        }
                        ui.separator();
                        if ui.button(crate::i18n::t("All settings…")).clicked() {
                            ui.close();
                            self.settings_open = true;
                        }
                    });
                    ui.menu_button("Help", |ui| {
                        if ui.button(crate::i18n::t("Open data folder")).clicked() {
                            ui.close();
                            let _ = std::fs::create_dir_all(model::data_dir());
                            sys::open_file(&model::data_dir().to_string_lossy());
                        }
                        if ui.button(crate::i18n::t("About Citadel")).clicked() {
                            ui.close();
                            self.about_open = true;
                        }
                    });
                });
            });
    }

    /// Import: pick a file; a password-protected one asks for its password first.
    fn import_profile(&mut self) {
        let Some(path) = sys::file_dialog(
            false,
            "Import profile",
            "Citadel profile (*.citadel;*.json)|*.citadel;*.json|All files (*.*)|*.*",
            "citadel",
        ) else {
            return;
        };
        match std::fs::read(&path) {
            Ok(bytes) if bytes.starts_with(sys::EXPORT_MAGIC) => {
                self.transfer = Some(Transfer { export: false, data: bytes, ..Transfer::default() });
            }
            Ok(bytes) => self.finish_import(&bytes),
            Err(e) => self.say(format!("Couldn't import: {e}"), true),
        }
    }

    pub(crate) fn finish_import(&mut self, bytes: &[u8]) {
        match std::str::from_utf8(bytes)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str::<Profile>(t).map_err(|e| e.to_string()))
        {
            Ok(mut pr) => {
                pr.initialized = true;
                pr.filters_on = self.filters_on;
                self.profile = pr;
                self.say("Profile imported.", false);
                self.changed(true);
            }
            Err(e) => self.say(format!("Couldn't import: {e}"), true),
        }
    }

    /// Export: opens the export window (password-protected by default).
    fn export_profile(&mut self) {
        self.transfer = Some(Transfer { export: true, ..Transfer::default() });
    }

    fn header(&mut self, ui: &mut Ui, p: &Pal) {
        egui::Panel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                let narrow = ui.available_width() < 950.0;
                ui.horizontal(|ui| {
                    theme::draw_shield(ui, 34.0, p.accent);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("Citadel").font(semibold(20.0)).color(p.text));
                        ui.label(RichText::new(crate::i18n::t("Network firewall")).size(11.5).color(p.muted));
                    });
                    ui.add_space(18.0);
                    let (text, color) = if self.busy {
                        ("Applying filters…", p.warn)
                    } else if self.filters_on {
                        ("Filters are enabled", p.ok)
                    } else {
                        ("Filters are disabled", p.bad)
                    };
                    theme::pill(ui, &crate::i18n::t(text), color);
                    if !self.filters_known && !narrow {
                        ui.label(RichText::new(crate::i18n::t("(last known)")).small().color(p.muted))
                            .on_hover_text("Windows reports the real state only to administrators.");
                    }
                    ui.add_space(8.0);
                    let locked = self.locked();
                    ui.add_enabled_ui(!locked, |ui| self.mode_picker(ui, p));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (label, color) = if self.filters_on {
                            ("Disable filters", Color32::from_rgb(0xdc, 0x26, 0x26))
                        } else {
                            ("Enable filters", p.ok)
                        };
                        let b = ui
                            .add_enabled_ui(!self.busy && !locked, |ui| theme::primary_button(ui, &crate::i18n::t(label), color))
                            .inner;
                        if b.clicked() {
                            self.confirm = Some(if !self.elevated {
                                Confirm::NeedAdmin
                            } else if self.filters_on {
                                Confirm::Disable
                            } else {
                                Confirm::Enable
                            });
                        }
                        ui.add_space(6.0);
                        if self.elevated {
                            theme::tag(ui, &crate::i18n::t("Administrator"), p.ok);
                        } else {
                            let r = ui.add(
                                egui::Button::new(
                                    RichText::new(if narrow { crate::i18n::t("Run as admin") } else { crate::i18n::t("Run as administrator") })
                                        .color(p.warn),
                                )
                                    .fill(p.warn.gamma_multiply(0.1))
                                    .stroke(Stroke::new(1.0, p.warn.gamma_multiply(0.5))),
                            );
                            if r.on_hover_text("Changing filters needs administrator rights.").clicked()
                                && self.shot.is_none()
                                && sys::relaunch_as_admin()
                            {
                                let _ = self.profile.save();
                                self.allow_close = true;
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        ui.add_space(14.0);
                        let rules = self.profile.user_rules.iter().filter(|r| r.enabled).count()
                            + if self.profile.settings.internal_rules_disabled {
                                0
                            } else {
                                self.profile.system_rules().iter().filter(|r| r.enabled).count()
                            };
                        let allowed = self.profile.apps.iter().filter(|a| self.profile.app_allowed(a)).count();
                        // The counts only show when there's room beside the mode picker.
                        if ui.available_width() > 280.0 {
                            stat(ui, p, "rules on", rules);
                        }
                        if ui.available_width() > 150.0 {
                            stat(ui, p, "apps allowed", allowed);
                        }
                    });
                });
            });
    }

    fn tab_bar(&mut self, ui: &mut Ui, p: &Pal) {
        let counts: HashMap<Tab, usize> = [
            (
                Tab::Apps,
                self.profile
                    .apps
                    .iter()
                    .filter(|a| matches!(a.kind(), AppKind::File | AppKind::System))
                    .count(),
            ),
            (Tab::Services, self.services.len()),
            (Tab::Uwp, self.uwp.len()),
            (Tab::SystemRules, self.profile.system_rules().len()),
            (Tab::UserRules, self.profile.user_rules.len()),
            (Tab::Blocklist, self.blocklist.len()),
            (Tab::Connections, self.conns.len()),
            (Tab::Traffic, self.fx.traffic.per_app.len()),
            (Tab::Log, self.log.len()),
        ]
        .into_iter()
        .collect();
        egui::Panel::left("nav")
            .exact_size(206.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin { left: 10, right: 10, top: 12, bottom: 10 }),
            )
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for (n, &(tab, label)) in TABS.iter().enumerate() {
                    if n == 0 || n == 5 {
                        if n == 5 {
                            ui.add_space(14.0);
                        }
                        let head = if n == 0 { "APPS AND RULES" } else { "NETWORK" };
                        ui.label(RichText::new(crate::i18n::t(head)).font(semibold(10.5)).color(p.muted));
                        ui.add_space(4.0);
                    }
                    let sel = self.tab == tab;
                    let count = counts.get(&tab).copied().unwrap_or(0);
                    let name_g = ui.painter().layout_no_wrap(
                        crate::i18n::t(label),
                        if sel { semibold(14.0) } else { egui::FontId::proportional(14.0) },
                        if sel { p.text } else { theme::mix(p.text, p.muted, 0.25) },
                    );
                    let count_g = ui.painter().layout_no_wrap(
                        count.to_string(),
                        semibold(11.0),
                        if sel { theme::on_color(p.accent) } else { p.muted },
                    );
                    let ns = name_g.size();
                    let cs = count_g.size();
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
                    if sel {
                        // An accent edge that follows the rounded corner: the accent shape, then the
                        // tinted fill drawn 3 px to the right of its left edge.
                        ui.painter().rect_filled(rect, CornerRadius::same(8), p.accent);
                        let inner = egui::Rect::from_min_max(egui::pos2(rect.left() + 3.0, rect.top()), rect.max);
                        ui.painter().rect_filled(inner, CornerRadius::same(8), theme::mix(p.chrome, p.accent, 0.2));
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(8), p.surface2);
                    }
                    let y = rect.center().y;
                    ui.painter().galley(egui::pos2(rect.left() + 14.0, y - ns.y / 2.0), name_g, p.text);
                    let badge = egui::Rect::from_min_size(
                        egui::pos2(rect.right() - cs.x - 20.0, y - cs.y / 2.0 - 1.0),
                        Vec2::new(cs.x + 12.0, cs.y + 2.0),
                    );
                    ui.painter().rect_filled(
                        badge,
                        CornerRadius::same(8),
                        if sel { p.accent } else { p.surface2 },
                    );
                    ui.painter().galley(egui::pos2(badge.left() + 6.0, y - cs.y / 2.0), count_g, p.muted);
                    if resp.clicked() && !sel {
                        self.tab = tab;
                        self.selected.clear();
                        if tab == Tab::Connections {
                            self.refresh_connections();
                        }
                    }
                }
            });
    }

    fn status_bar(&mut self, ui: &mut Ui, p: &Pal) {
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::symmetric(14, 5)),
            )
            .show(ui, |ui| {
                let narrow = ui.available_width() < 940.0;
                ui.horizontal(|ui| {
                    let (dot, text) = if self.busy {
                        (p.warn, "Applying filters")
                    } else if self.filters_on {
                        (
                            p.ok,
                            if self.profile.settings.permanent {
                                "Filters are enabled."
                            } else {
                                "Filters are enabled until reboot."
                            },
                        )
                    } else {
                        (p.bad, "Filters are disabled!")
                    };
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.0, dot);
                    ui.label(RichText::new(crate::i18n::t(text)).small());
                    ui.separator();
                    let s = &self.profile.settings;
                    let mode = match (s.block_outbound, s.block_inbound) {
                        (true, true) => "Unknown apps blocked, both directions",
                        (true, false) => "Unknown apps blocked, outbound",
                        (false, true) => "Inbound blocked only",
                        (false, false) => "Rules only",
                    };
                    ui.label(RichText::new(crate::i18n::t(mode)).small().color(p.muted));
                    if !narrow {
                        ui.separator();
                        let monitor = if self.monitor.is_some() {
                            crate::i18n::t("Watching for blocked packets")
                        } else {
                            format!("Packet watch off: {}", self.monitor_error.clone().unwrap_or_default())
                        };
                        ui.label(RichText::new(monitor).small().color(p.muted));
                    }
                    if let Some(e) = self.fx.apply_error.clone() {
                        ui.separator();
                        let r = ui.add(
                            egui::Label::new(RichText::new(crate::i18n::t("⚠ Filters not updated — click to retry")).small().color(p.bad))
                                .sense(Sense::click()),
                        );
                        if r.on_hover_text(e).clicked() {
                            self.apply();
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format!("Citadel {}", env!("CARGO_PKG_VERSION"))).small().color(p.muted));
                        ui.separator();
                        // Quick text size control: − 115% +
                        let ctx = ui.ctx().clone();
                        let z = self.profile.settings.zoom;
                        if ui.small_button(RichText::new("A+").strong()).on_hover_text("Larger text (Ctrl +)").clicked() {
                            self.set_zoom(&ctx, z + ZOOM_STEP);
                        }
                        if ui
                            .add(egui::Label::new(RichText::new(format!("{:.0}%", z * 100.0)).small()).sense(Sense::click()))
                            .on_hover_text("Text size — click to reset (Ctrl 0)")
                            .clicked()
                        {
                            self.set_zoom(&ctx, 1.0);
                        }
                        if ui.small_button(RichText::new("A-").strong()).on_hover_text("Smaller text (Ctrl -)").clicked() {
                            self.set_zoom(&ctx, z - ZOOM_STEP);
                        }
                        ui.label(RichText::new(crate::i18n::t("Text size")).small().color(p.muted));
                    });
                });
            });
    }

    pub(crate) fn toolbar(&mut self, ui: &mut Ui, extra: impl FnOnce(&mut Self, &mut Ui)) {
        // On a narrow window the buttons go on a row of their own and wrap.
        let narrow = ui.available_width() < 900.0;
        let mut extra = Some(extra);
        ui.horizontal(|ui| {
            if self.profile.settings.show_search_bar {
                let w = if narrow { 260.0 } else { (ui.available_width() - 690.0).clamp(110.0, 260.0) };
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text(crate::i18n::t("Search"))
                        .desired_width(w)
                        .margin(egui::Margin::symmetric(8, 5)),
                );
                if !self.search.is_empty() && ui.small_button("✕").clicked() {
                    self.search.clear();
                }
            }
            if !narrow {
                if let Some(f) = extra.take() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| f(self, ui));
                }
            }
        });
        if narrow {
            ui.add_space(4.0);
            if let Some(f) = extra.take() {
                ui.horizontal_wrapped(|ui| f(self, ui));
            }
        }
        ui.add_space(8.0);
    }

    fn body(&mut self, ui: &mut Ui, p: &Pal) {
        match self.tab {
            Tab::Apps => self.apps_view(ui, p),
            Tab::Services => self.services_view(ui, p),
            Tab::Uwp => self.uwp_view(ui, p),
            Tab::SystemRules => self.rules_view(ui, p, true),
            Tab::UserRules => self.rules_view(ui, p, false),
            Tab::Blocklist => self.blocklist_view(ui, p),
            Tab::Connections => self.connections_view(ui, p),
            Tab::Traffic => self.traffic_view(ui, p),
            Tab::Log => self.log_view(ui, p),
        }
    }

    pub(crate) fn run_acts(&mut self, acts: Vec<Act>, ctx: &egui::Context) {
        for a in acts {
            match a {
                Act::Toggle(path, on) => {
                    if on && self.profile.settings.confirm_allow {
                        self.confirm = Some(Confirm::AllowApp(path));
                    } else {
                        self.set_app(&path, on);
                    }
                }
                Act::Select(key, multi) => {
                    if multi {
                        if !self.selected.remove(&key) {
                            self.selected.insert(key);
                        }
                    } else {
                        self.selected = [key].into();
                    }
                }
                Act::Timer(path, secs) => {
                    if secs == 0 {
                        if let Some(i) = self.profile.find_app(&path) {
                            self.profile.apps[i].timer_end = None;
                            self.changed(true);
                        }
                    } else {
                        self.set_timer(&path, secs);
                    }
                }
                Act::NoNotify(path, v) => {
                    let i = self.profile.add_app(&path);
                    self.profile.apps[i].no_notify = v;
                    self.changed(false);
                }
                Act::NewRule(path, remote) => self.new_rule_for(path.as_deref(), &remote),
                Act::EditRule(name, system) => self.edit_rule(&name, system),
                Act::ToggleRule(name, system, on) => {
                    if system {
                        self.profile.system_rules.insert(name, on);
                    } else if let Some(r) = self.profile.user_rules.iter_mut().find(|r| r.name == name) {
                        r.enabled = on;
                    }
                    self.changed(true);
                }
                Act::Delete(paths) => self.confirm = Some(Confirm::DeleteApps(paths)),
                Act::DeleteRules(names) => self.confirm = Some(Confirm::DeleteRules(names)),
                Act::Open(path) => sys::open_containing_folder(&path),
                Act::Copy(text) => ctx.copy_text(text),
                Act::LanOnly(path, on) => {
                    let i = self.profile.add_app(&path);
                    self.profile.apps[i].lan_only = on;
                    if on {
                        self.profile.apps[i].enabled = true;
                    }
                    self.changed(true);
                }
                Act::Generalize(path) => {
                    let pattern = model::generalize_path(&path);
                    if pattern == path {
                        // Nothing that looks like a version number: let the person write the pattern.
                        self.fx.path_edit = Some((path.clone(), path));
                    } else {
                        self.fx.path_edit = Some((path, pattern));
                    }
                }
                Act::EditPath(path) => self.fx.path_edit = Some((path.clone(), path)),
                Act::CheckAccess(path) => self.check_access(&path),
                Act::UploadLimit(path) => {
                    let cur = self.profile.find_app_for(&path).map(|i| self.profile.apps[i].upload_kbps).unwrap_or(0);
                    self.fx.limit_edit = Some((path, cur));
                }
                Act::ShowInList(path) => {
                    let i = self.profile.add_app(&path);
                    let key = self.profile.apps[i].path.clone();
                    self.tab = match self.profile.apps[i].kind() {
                        AppKind::Service => Tab::Services,
                        AppKind::Uwp => Tab::Uwp,
                        _ => Tab::Apps,
                    };
                    self.search.clear();
                    self.selected = [key].into();
                    self.changed(false);
                }
                Act::AddApp(path) => {
                    self.profile.add_app(&path);
                    self.say(format!("Added {}", self.display_name(&path)), false);
                    self.changed(false);
                }
            }
        }
    }
}

pub(crate) fn stat(ui: &mut Ui, p: &Pal, label: &str, n: usize) {
    ui.label(RichText::new(crate::i18n::t(label)).small().color(p.muted));
    ui.label(RichText::new(n.to_string()).font(semibold(15.0)));
    ui.add_space(8.0);
}

pub(crate) fn hint(ui: &mut Ui, p: &Pal, text: &str) {
    // Indented under the label above, and every wrapped line keeps the indent.
    ui.add_space(-3.0);
    egui::Frame::new().inner_margin(egui::Margin { left: 26, right: 0, top: 0, bottom: 0 }).show(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(crate::i18n::t(text)).small().color(p.muted)).wrap());
    });
}

pub(crate) fn empty(ui: &mut Ui, p: &Pal, text: &str) {
    theme::card(ui, p, |ui| {
        ui.set_min_size(Vec2::new(ui.available_width(), 160.0));
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new(crate::i18n::t(text)).color(p.muted));
        });
    });
}
