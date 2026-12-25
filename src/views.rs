// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! The eight tabs of Citadel's main window.

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Ui, Vec2};
use egui_extras::Column;

use crate::app::{
    app_badge, col, empty, fmt_left, fmt_long, fmt_time, sort_header, table, Act, CitadelApp, Confirm, ROW_H, TIMERS,
};
use crate::model::{self, AppKind, BlockGroup, Rule};
use crate::sys;
use crate::theme::{self, semibold, Pal};

impl CitadelApp {
    // ------------------------------------------------------------ Apps

    pub(crate) fn apps_view(&mut self, ui: &mut Ui, p: &Pal) {
        self.toolbar(ui, |me, ui| {
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(crate::i18n::t("➕  Add app")).font(semibold(13.5)).color(theme::on_color(p.accent)),
                    )
                    .fill(p.accent)
                    .stroke(egui::Stroke::NONE),
                )
                .clicked()
            {
                me.add_app_dialog();
            }
            if ui
                .button(crate::i18n::t("Allow an open app…"))
                .on_hover_text("Pick the window of a running app to give it network access")
                .clicked()
            {
                me.open_pick_window();
            }
            let sel: Vec<String> = me.selected.iter().cloned().collect();
            let deletable = !sel.is_empty()
                && sel
                    .iter()
                    .all(|s| me.profile.find_app(s).map(|i| !me.profile.apps[i].undeletable).unwrap_or(false));
            if ui.add_enabled(deletable, egui::Button::new(crate::i18n::t("🗑  Delete"))).clicked() {
                me.confirm = Some(Confirm::DeleteApps(sel.clone()));
            }
            if ui.add_enabled(!sel.is_empty(), egui::Button::new(crate::i18n::t("Block selected"))).clicked() {
                for s in &sel {
                    me.set_app(s, false);
                }
            }
            if ui.add_enabled(!sel.is_empty(), egui::Button::new(crate::i18n::t("Allow selected"))).clicked() {
                for s in &sel {
                    me.set_app(s, true);
                }
            }
        });

        let now = model::now();
        // Groups: 0 with internet access, 1 with timer, 2 with user rules, 3 without.
        let mut rows: Vec<(u8, usize)> = vec![];
        for (i, a) in self.profile.apps.iter().enumerate() {
            if !matches!(a.kind(), AppKind::File | AppKind::System) {
                continue;
            }
            if !self.matches(&[&a.path, &a.notes]) {
                continue;
            }
            let allowed = self.profile.app_allowed(a);
            let user_rules = self
                .profile
                .user_rules
                .iter()
                .any(|r| r.enabled && r.apps.iter().any(|x| x.eq_ignore_ascii_case(&a.path)));
            let group = if allowed && a.timer_end.is_some() {
                1
            } else if user_rules && allowed {
                2
            } else if user_rules {
                3
            } else if allowed {
                0
            } else {
                4
            };
            rows.push((group, i));
        }
        let mut sort = self.fx.sorts.get("apps").copied();
        rows.sort_by(|x, y| {
            x.0.cmp(&y.0).then_with(|| {
                let (a, b) = (&self.profile.apps[x.1], &self.profile.apps[y.1]);
                let by_name = a.file_name().to_lowercase().cmp(&b.file_name().to_lowercase());
                let o = match sort.map(|s| s.0) {
                    Some(0) => self.profile.app_allowed(b).cmp(&self.profile.app_allowed(a)),
                    Some(1) => by_name,
                    Some(2) => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
                    Some(3) => a.added.cmp(&b.added),
                    Some(4) => a.timer_end.cmp(&b.timer_end),
                    _ => std::cmp::Ordering::Equal,
                };
                let o = if matches!(sort, Some((_, false))) { o.reverse() } else { o };
                o.then(by_name)
            })
        });
        let n_all = rows.len();
        let n_allowed = rows.iter().filter(|r| r.0 <= 2).count();
        let mut filter = self.fx.apps_filter;
        rows.retain(|r| match filter {
            1 => r.0 <= 2,
            2 => r.0 >= 3,
            _ => true,
        });
        ui.horizontal(|ui| {
            for (v, label, n) in [(0u8, "All", n_all), (1, "Allowed", n_allowed), (2, "Blocked", n_all - n_allowed)] {
                let txt = format!("{}  {}", crate::i18n::t(label), n);
                let on = filter == v;
                let (fill, fg) = if on { (theme::mix(p.surface, p.accent, 0.25), p.accent) } else { (p.surface2, p.text) };
                let b = egui::Button::new(RichText::new(txt).font(semibold(13.0)).color(fg))
                    .fill(fill)
                    .stroke(Stroke::new(1.0, if on { p.accent } else { p.border }))
                    .corner_radius(CornerRadius::same(14));
                if ui.add(b).clicked() {
                    filter = v;
                }
            }
        });
        ui.add_space(6.0);
        self.fx.apps_filter = filter;
        let total = n_all;
        let counts: Vec<usize> = (0..5u8).map(|g| rows.iter().filter(|r| r.0 == g).count()).collect();
        // Group headers (Err) followed by their rows.
        let mut flat: Vec<Result<usize, u8>> = vec![];
        for g in 0..5u8 {
            if counts[g as usize] > 0 {
                flat.push(Err(g));
                flat.extend(rows.iter().filter(|r| r.0 == g).map(|r| Ok(r.1)));
            }
        }
        let ctx = ui.ctx().clone();
        let paths: Vec<String> = flat.iter().filter_map(|f| f.ok()).map(|i| self.profile.apps[i].path.clone()).collect();
        self.refresh_patterns(paths.iter().map(|s| s.as_str()));
        self.load_icons(&ctx, paths.iter().map(|s| s.as_str()));
        let delete_key = ctx.input(|i| i.key_pressed(egui::Key::Delete));
        let multi = ctx.input(|i| i.modifiers.ctrl);
        if rows.is_empty() {
            empty(ui, p, "No apps match. Use \"Add app\", or wait for Citadel to list apps it blocks.");
            return;
        }
        let mut acts = vec![];
        theme::card(ui, p, |ui| {
            // The Path column takes the space that is left, so the table always fits.
            // Tighter columns when the window is small or the side panel is open.
            let win_w = ctx.content_rect().width();
            let tight = win_w < 900.0 || (self.selected.len() == 1 && win_w < 1300.0);
            let tid = if tight { "apps2_t" } else { "apps2" };
            let (w_name, w_added, w_left, w_rules) = if tight { (160.0, 144.0, 64.0, 46.0) } else { (190.0, 140.0, 70.0, 50.0) };
            table(ui, tid, true)
                .column(Column::exact(30.0))
                .column(col(w_name))
                .column(Column::remainder().at_least(80.0).clip(true).resizable(false))
                .column(col(w_added))
                .column(col(w_left))
                .column(col(w_rules))
                .header(28.0, |mut h| sort_header(&mut h, p, &["", "Name", "Path", "Added", "Time left", "Rules"], &[5], &mut sort))
                .body(|body| {
                    body.rows(ROW_H, flat.len(), |mut row| {
                        let i = match flat[row.index()] {
                            Ok(i) => i,
                            Err(g) => {
                                let (label, c) = match g {
                                    0 => ("Apps with internet access", p.ok),
                                    1 => ("Apps with timer", p.warn),
                                    2 => ("Apps with your own rules (allowed)", p.accent),
                                    3 => ("Apps with your own rules (blocked)", p.accent),
                                    _ => ("Apps without internet access", p.bad),
                                };
                                let n = counts[g as usize];
                                row.col(|_| {});
                                row.col(|ui| {
                                    ui.label(RichText::new(crate::i18n::t(label)).font(semibold(12.5)).color(c));
                                    theme::tag(ui, &format!("{n}/{total}"), c);
                                });
                                for _ in 0..4 {
                                    row.col(|_| {});
                                }
                                return;
                            }
                        };
                        let a = &self.profile.apps[i];
                        let path = a.path.clone();
                        let allowed_now = self.profile.app_allowed(a);
                        row.set_selected(self.selected.contains(&path));
                        let missing = a.kind() == AppKind::File
                            && if a.is_pattern() {
                                self.pattern_matches(&a.path).is_empty()
                            } else {
                                !std::path::Path::new(&a.path).exists()
                            };
                        // Apps on a timer get a yellow highlight.
                        let timed = allowed_now && a.timer_end.is_some();
                        let tint = |ui: &mut Ui| {
                            if timed {
                                ui.painter().rect_filled(
                                    ui.max_rect().expand2(Vec2::new(4.0, 1.0)),
                                    0.0,
                                    p.warn.gamma_multiply(0.18),
                                );
                            }
                        };
                        row.col(|ui| {
                            tint(ui);
                            let mut on = a.enabled;
                            if theme::tick(ui, p, &mut on).changed() {
                                acts.push(Act::Toggle(path.clone(), on));
                            }
                        });
                        row.col(|ui| {
                            tint(ui);
                            self.app_icon(ui, p, &a.path);
                            let mut t = RichText::new(self.display_name(&a.path));
                            if missing {
                                t = t.color(p.bad);
                            }
                            let hover = if a.is_pattern() {
                                let m = self.pattern_matches(&a.path);
                                if m.is_empty() {
                                    "This pattern matches no file right now".to_string()
                                } else {
                                    format!("Matches right now:\n{}", m.join("\n"))
                                }
                            } else if missing {
                                "File not found".to_string()
                            } else {
                                a.path.clone()
                            };
                            ui.label(t).on_hover_text(hover);
                            if a.undeletable {
                                ui.label(RichText::new("🔒").small().color(p.muted))
                                    .on_hover_text("Needed by Windows or Citadel; can't be deleted");
                            }
                            if a.no_notify {
                                ui.label(RichText::new("🔕").small().color(p.muted))
                                    .on_hover_text("Notifications are off for this app");
                            }
                            if self.profile.settings.check_signatures && a.enabled && !a.is_pattern() && !missing && a.kind() == AppKind::File {
                                self.sig_badge(ui, p, &a.path);
                            }
                            if a.is_pattern() {
                                let n = self.pattern_matches(&a.path).len();
                                let (txt, c) = if n == 0 {
                                    ("any version · no match".to_string(), p.bad)
                                } else {
                                    (format!("any version · {n} match{}", if n == 1 { "" } else { "es" }), p.ok)
                                };
                                theme::tag(ui, &txt, c)
                            }
                            if a.lan_only {
                                theme::tag(ui, "LAN only", p.warn);
                            }
                            if a.upload_kbps > 0 {
                                theme::tag(ui, &format!("↑ {} KB/s", a.upload_kbps), p.muted);
                            }
                        });
                        row.col(|ui| {
                            tint(ui);
                            ui.label(RichText::new(&a.path).color(p.muted));
                        });
                        row.col(|ui| {
                            tint(ui);
                            ui.label(RichText::new(fmt_long(a.added)).color(p.muted));
                        });
                        row.col(|ui| {
                            tint(ui);
                            match a.timer_end {
                                Some(t) if allowed_now => {
                                    ui.label(RichText::new(fmt_left(t - now)).font(semibold(13.0)).color(p.warn));
                                }
                                _ => {
                                    ui.label(RichText::new("—").color(p.muted));
                                }
                            }
                        });
                        row.col(|ui| {
                            tint(ui);
                            let rules = self.profile.rules_for_app(&a.path);
                            if rules.is_empty() {
                                ui.label(RichText::new("—").color(p.muted));
                            } else {
                                let lines = self.profile.rule_lines_for_app(&a.path);
                                ui.label(rules.join(", ")).on_hover_text(format!(
                                    "{}\n\nThese rules work even while the app itself is blocked.",
                                    lines.join("\n")
                                ));
                            }
                        });
                        let resp = row.response();
                        if resp.clicked() {
                            acts.push(Act::Select(path.clone(), multi));
                        }
                        if resp.double_clicked() {
                            acts.push(Act::Toggle(path.clone(), !a.enabled));
                        }
                        let undeletable = a.undeletable;
                        let no_notify = a.no_notify;
                        let enabled = a.enabled;
                        let has_timer = a.timer_end.is_some();
                        let lan_only = a.lan_only;
                        let is_file = a.kind() == AppKind::File;
                        let is_pattern = a.is_pattern();
                        resp.container_context_menu(|ui| {
                            if ui.button(if enabled { "Block network access" } else { "Allow network access" }).clicked() {
                                acts.push(Act::Toggle(path.clone(), !enabled));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Check access…")).on_hover_text("Why can or can't this app connect?").clicked() {
                                acts.push(Act::CheckAccess(path.clone()));
                                ui.close();
                            }
                            timer_menu(ui, &mut acts, &path, has_timer);
                            let mut lan = lan_only;
                            if crate::theme::check(ui, &mut lan, crate::i18n::t("Local network only"))
                                .on_hover_text("Allowed to this PC and your local network (printer, NAS…), never the internet")
                                .clicked()
                            {
                                acts.push(Act::LanOnly(path.clone(), lan));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Create rule…")).clicked() {
                                acts.push(Act::NewRule(Some(path.clone()), String::new()));
                                ui.close();
                            }
                            research_menu(ui, &path);
                            if is_file {
                                ui.separator();
                                if !is_pattern
                                    && ui
                                        .button(crate::i18n::t("Match any version (survives updates)"))
                                        .on_hover_text("Replaces version numbers in the path with *")
                                        .clicked()
                                {
                                    acts.push(Act::Generalize(path.clone()));
                                    ui.close();
                                }
                                if ui.button(crate::i18n::t("Edit path…")).clicked() {
                                    acts.push(Act::EditPath(path.clone()));
                                    ui.close();
                                }
                                if ui.button(crate::i18n::t("Upload speed limit…")).clicked() {
                                    acts.push(Act::UploadLimit(path.clone()));
                                    ui.close();
                                }
                            }
                            if ui.button(if no_notify { "Enable notifications" } else { "Disable notifications" }).clicked() {
                                acts.push(Act::NoNotify(path.clone(), !no_notify));
                                ui.close();
                            }
                            ui.separator();
                            if ui.button(crate::i18n::t("Open containing folder")).clicked() {
                                acts.push(Act::Open(path.clone()));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Copy path")).clicked() {
                                acts.push(Act::Copy(path.clone()));
                                ui.close();
                            }
                            ui.separator();
                            if ui.add_enabled(!undeletable, egui::Button::new(crate::i18n::t("Delete"))).clicked() {
                                acts.push(Act::Delete(vec![path.clone()]));
                                ui.close();
                            }
                        });
                    });
                });
        });
        if delete_key && !self.selected.is_empty() && self.confirm.is_none() && self.editor.is_none() {
            let sel: Vec<String> = self
                .selected
                .iter()
                .filter(|s| self.profile.find_app(s).map(|i| !self.profile.apps[i].undeletable).unwrap_or(false))
                .cloned()
                .collect();
            if !sel.is_empty() {
                acts.push(Act::Delete(sel));
            }
        }
        self.set_sort("apps", sort);
        self.run_acts(acts, &ctx);
    }

    /// The panel on the right of the Apps tab: details of the one selected app.
    pub(crate) fn app_detail(&mut self, ui: &mut Ui, p: &Pal) {
        if self.selected.len() != 1 || ui.max_rect().width() < 1090.0 {
            return;
        }
        let Some(path) = self.selected.iter().next().cloned() else { return };
        let Some(i) = self.profile.find_app(&path) else { return };
        if !matches!(self.profile.apps[i].kind(), AppKind::File | AppKind::System) {
            return;
        }
        let allowed = self.profile.app_allowed(&self.profile.apps[i]);
        let (enabled, added, upload, lan_only, timer, undeletable, is_file, is_pattern) = {
            let a = &self.profile.apps[i];
            (a.enabled, a.added, a.upload_kbps, a.lan_only, a.timer_end.is_some(), a.undeletable, a.kind() == AppKind::File, a.is_pattern())
        };
        let name = self.display_name(&path);
        let mut acts: Vec<Act> = vec![];
        egui::Panel::right("app_detail")
            .exact_size(280.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    self.app_icon(ui, p, &path);
                    ui.label(RichText::new(&name).font(semibold(16.0)));
                });
                let (state, c) = if allowed { ("Allowed", p.ok) } else { ("Blocked", p.bad) };
                ui.label(RichText::new(crate::i18n::t(state)).font(semibold(12.5)).color(c));
                if timer || lan_only || is_pattern {
                    ui.horizontal_wrapped(|ui| {
                        if timer {
                            theme::tag(ui, "Timer", p.warn);
                        }
                        if lan_only {
                            theme::tag(ui, "LAN only", p.warn);
                        }
                        if is_pattern {
                            theme::tag(ui, "any version", p.ok);
                        }
                    });
                }
                ui.add_space(6.0);
                if ui.add(egui::Button::new(crate::i18n::t("Check access…")).min_size(Vec2::new(ui.available_width(), 34.0))).clicked() {
                    acts.push(Act::CheckAccess(path.clone()));
                }
                let half = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
                ui.horizontal(|ui| {
                    let toggle = if enabled { crate::i18n::t("Block") } else { crate::i18n::t("Allow") };
                    if ui
                        .add_sized(
                            [half, 34.0],
                            egui::Button::new(RichText::new(toggle).font(semibold(13.5))).fill(theme::mix(p.surface2, p.accent, 0.2)),
                        )
                        .clicked()
                    {
                        acts.push(Act::Toggle(path.clone(), !enabled));
                    }
                    if ui
                        .add_enabled(
                            !undeletable,
                            egui::Button::new(RichText::new(crate::i18n::t("Delete")).color(p.bad))
                                .stroke(egui::Stroke::new(1.0, p.bad.gamma_multiply(0.5)))
                                .min_size(Vec2::new(half, 34.0)),
                        )
                        .clicked()
                    {
                        acts.push(Act::Delete(vec![path.clone()]));
                    }
                });
                ui.add_space(8.0);
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                theme::card(ui, p, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(RichText::new(crate::i18n::t("Signature")).small().color(p.muted));
                    if is_file && !is_pattern && std::path::Path::new(&path).exists() {
                        match crate::sig::status(&path) {
                            None => {
                                ui.label(RichText::new("Checking…").color(p.muted));
                                ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
                            }
                            Some(crate::sig::Trust::Signed(by)) => {
                                ui.label(RichText::new(format!("Signed by {by}")).font(semibold(13.5)).color(p.ok));
                            }
                            Some(crate::sig::Trust::Unsigned) => {
                                ui.label(RichText::new("Not signed").font(semibold(13.5)).color(p.warn));
                            }
                            Some(crate::sig::Trust::Invalid(why)) => {
                                ui.label(RichText::new(format!("Invalid signature: {why}")).color(p.bad));
                            }
                        }
                    } else {
                        ui.label(RichText::new("—").color(p.muted));
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new(crate::i18n::t("Location")).small().color(p.muted));
                    ui.label(RichText::new(&path).size(12.0).color(p.text));
                    ui.add_space(6.0);
                    ui.label(RichText::new(crate::i18n::t("Added")).small().color(p.muted));
                    ui.label(RichText::new(fmt_long(added)).font(semibold(13.5)));
                });
                theme::card(ui, p, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(RichText::new(crate::i18n::t("Speed limit")).font(semibold(13.5)));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(crate::i18n::t("Upload")).color(p.muted));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if upload > 0 {
                                ui.label(RichText::new(format!("{upload} KB/s")).font(semibold(13.5)));
                            } else {
                                ui.label(RichText::new("No limit").color(p.muted));
                            }
                        });
                    });
                });
                if path.contains('\\') {
                    ui.add_space(6.0);
                    let wide = Vec2::new(ui.available_width(), 34.0);
                    if ui
                        .add(egui::Button::new(crate::i18n::t("🔎 Search the web for this app")).min_size(wide))
                        .on_hover_text("Opens a web search for this file's name in your browser")
                        .clicked()
                    {
                        sys::open_file(&crate::about::search_url(&path));
                    }
                    match crate::about::file_hash(&path) {
                        Some(Some(h)) => {
                            if ui
                                .add(egui::Button::new(crate::i18n::t("🛡 Check on VirusTotal")).min_size(wide))
                                .on_hover_text("Opens VirusTotal in your browser with this file's fingerprint (SHA-256). Only the fingerprint is used, not the file.")
                                .clicked()
                            {
                                sys::open_file(&crate::about::virustotal_url(&h));
                            }
                        }
                        Some(None) => {}
                        None => {
                            ui.add_enabled(
                                false,
                                egui::Button::new("🛡 Check on VirusTotal (preparing fingerprint…)").min_size(wide),
                            );
                            ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
                        }
                    }
                }
                });
            });
        let ctx = ui.ctx().clone();
        self.run_acts(acts, &ctx);
    }

    // ------------------------------------------------------------ Services / UWP

    pub(crate) fn services_view(&mut self, ui: &mut Ui, p: &Pal) {
        self.toolbar(ui, |me, ui| {
            if ui.button(crate::i18n::t("⟳  Refresh")).clicked() {
                me.services = sys::list_services();
            }
        });
        let mut list: Vec<sys::ServiceInfo> = self
            .services
            .iter()
            .filter(|s| self.matches(&[&s.name, &s.display]))
            .cloned()
            .collect();
        let mut sort = self.fx.sorts.get("services").copied();
        if let Some((c, asc)) = sort {
            match c {
                0 => list.sort_by_cached_key(|s| {
                    !self.profile.find_app(&s.name).map(|i| self.profile.apps[i].enabled).unwrap_or(false)
                }),
                1 => list.sort_by_cached_key(|s| s.display.to_lowercase()),
                2 => list.sort_by_cached_key(|s| s.name.to_lowercase()),
                _ => list.sort_by_key(|s| !s.running),
            }
            if !asc {
                list.reverse();
            }
        }
        if list.is_empty() {
            empty(ui, p, "No services found.");
            return;
        }
        let mut acts = vec![];
        let ctx = ui.ctx().clone();
        let multi = ctx.input(|i| i.modifiers.ctrl);
        theme::card(ui, p, |ui| {
            table(ui, "services", true)
                .column(Column::exact(30.0))
                .column(col(360.0))
                .column(col(220.0))
                .column(col(100.0))
                .column(Column::remainder().clip(true))
                .header(28.0, |mut h| sort_header(&mut h, p, &["", "Service", "Name", "State", "Rules"], &[4], &mut sort))
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let s = &list[row.index()];
                        let enabled = self
                            .profile
                            .find_app(&s.name)
                            .map(|i| self.profile.apps[i].enabled)
                            .unwrap_or(false);
                        row.set_selected(self.selected.contains(&s.name));
                        row.col(|ui| {
                            let mut on = enabled;
                            if theme::tick(ui, p, &mut on).changed() {
                                acts.push(Act::Toggle(s.name.clone(), on));
                            }
                        });
                        row.col(|ui| {
                            app_badge(ui, p, AppKind::Service);
                            ui.label(&s.display);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&s.name).color(p.muted));
                        });
                        row.col(|ui| {
                            if s.running {
                                theme::tag(ui, "Running", p.ok);
                            } else {
                                ui.label(RichText::new(crate::i18n::t("Stopped")).color(p.muted));
                            }
                        });
                        row.col(|ui| {
                            let r = self.profile.rules_for_app(&s.name);
                            ui.label(if r.is_empty() { "—".to_string() } else { r.join(", ") });
                        });
                        let resp = row.response();
                        if resp.clicked() {
                            acts.push(Act::Select(s.name.clone(), multi));
                        }
                        resp.container_context_menu(|ui| {
                            if ui.button(if enabled { "Block network access" } else { "Allow network access" }).clicked() {
                                acts.push(Act::Toggle(s.name.clone(), !enabled));
                                ui.close();
                            }
                            let has_timer = self
                                .profile
                                .find_app(&s.name)
                                .map(|i| self.profile.apps[i].timer_end.is_some())
                                .unwrap_or(false);
                            timer_menu(ui, &mut acts, &s.name, has_timer);
                            if ui.button(crate::i18n::t("Create rule…")).clicked() {
                                acts.push(Act::NewRule(Some(s.name.clone()), String::new()));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Copy name")).clicked() {
                                acts.push(Act::Copy(s.name.clone()));
                                ui.close();
                            }
                        });
                    });
                });
        });
        self.set_sort("services", sort);
        self.run_acts(acts, &ctx);
    }

    pub(crate) fn uwp_view(&mut self, ui: &mut Ui, p: &Pal) {
        self.toolbar(ui, |me, ui| {
            if ui.button(crate::i18n::t("⟳  Refresh")).clicked() {
                me.uwp = sys::list_uwp();
            }
        });
        let mut list: Vec<sys::UwpInfo> = self
            .uwp
            .iter()
            .filter(|u| self.matches(&[&u.name, &u.moniker]))
            .cloned()
            .collect();
        let mut sort = self.fx.sorts.get("uwp").copied();
        if let Some((c, asc)) = sort {
            match c {
                0 => list.sort_by_cached_key(|u| {
                    !self.profile.find_app(&u.sid).map(|i| self.profile.apps[i].enabled).unwrap_or(false)
                }),
                1 => list.sort_by_cached_key(|u| u.name.to_lowercase()),
                _ => list.sort_by_cached_key(|u| u.moniker.to_lowercase()),
            }
            if !asc {
                list.reverse();
            }
        }
        if list.is_empty() {
            empty(ui, p, "No Store (UWP) apps found for this user.");
            return;
        }
        let mut acts = vec![];
        let ctx = ui.ctx().clone();
        let multi = ctx.input(|i| i.modifiers.ctrl);
        theme::card(ui, p, |ui| {
            table(ui, "uwp", true)
                .column(Column::exact(30.0))
                .column(col(300.0))
                .column(col(380.0))
                .column(Column::remainder().clip(true))
                .header(28.0, |mut h| sort_header(&mut h, p, &["", "App", "Package", "Rules"], &[3], &mut sort))
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let u = &list[row.index()];
                        let enabled = self
                            .profile
                            .find_app(&u.sid)
                            .map(|i| self.profile.apps[i].enabled)
                            .unwrap_or(false);
                        row.set_selected(self.selected.contains(&u.sid));
                        row.col(|ui| {
                            let mut on = enabled;
                            if theme::tick(ui, p, &mut on).changed() {
                                acts.push(Act::Toggle(u.sid.clone(), on));
                            }
                        });
                        row.col(|ui| {
                            app_badge(ui, p, AppKind::Uwp);
                            ui.label(&u.name).on_hover_text(&u.sid);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&u.moniker).color(p.muted));
                        });
                        row.col(|ui| {
                            let r = self.profile.rules_for_app(&u.sid);
                            ui.label(if r.is_empty() { "—".to_string() } else { r.join(", ") });
                        });
                        let resp = row.response();
                        if resp.clicked() {
                            acts.push(Act::Select(u.sid.clone(), multi));
                        }
                        resp.container_context_menu(|ui| {
                            if ui.button(if enabled { "Block network access" } else { "Allow network access" }).clicked() {
                                acts.push(Act::Toggle(u.sid.clone(), !enabled));
                                ui.close();
                            }
                            let has_timer = self
                                .profile
                                .find_app(&u.sid)
                                .map(|i| self.profile.apps[i].timer_end.is_some())
                                .unwrap_or(false);
                            timer_menu(ui, &mut acts, &u.sid, has_timer);
                            if ui.button(crate::i18n::t("Create rule…")).clicked() {
                                acts.push(Act::NewRule(Some(u.sid.clone()), String::new()));
                                ui.close();
                            }
                        });
                    });
                });
        });
        self.set_sort("uwp", sort);
        self.run_acts(acts, &ctx);
    }

    // ------------------------------------------------------------ Rules

    pub(crate) fn rules_view(&mut self, ui: &mut Ui, p: &Pal, system: bool) {
        let warn = p.warn;
        self.toolbar(ui, |me, ui| {
            if !system {
                let sel: Vec<String> = me.selected.iter().cloned().collect();
                if ui.add_enabled(!sel.is_empty(), egui::Button::new(crate::i18n::t("🗑  Delete"))).clicked() {
                    me.confirm = Some(Confirm::DeleteRules(sel.clone()));
                }
                if ui.add_enabled(sel.len() == 1, egui::Button::new(crate::i18n::t("✏  Edit"))).clicked() {
                    me.edit_rule(&sel[0], false);
                }
                if ui.button(crate::i18n::t("➕  Add rule")).clicked() {
                    me.new_rule_for(None, "");
                }
            } else if me.profile.settings.internal_rules_disabled {
                ui.label(RichText::new(crate::i18n::t("System rules are turned off in Settings")).color(warn));
            }
        });
        let list: Vec<Rule> = if system {
            self.profile.system_rules()
        } else {
            self.profile.user_rules.clone()
        };
        let mut list: Vec<Rule> = list
            .into_iter()
            .filter(|r| self.matches(&[&r.name, &r.remote, &r.local, &r.apps.join(" ")]))
            .collect();
        let sort_key: &'static str = if system { "sysrules" } else { "userrules" };
        let mut sort = self.fx.sorts.get(sort_key).copied();
        if let Some((c, asc)) = sort {
            match c {
                0 => list.sort_by_key(|r| !r.enabled),
                1 => list.sort_by_cached_key(|r| r.name.to_lowercase()),
                2 => list.sort_by_key(|r| r.block),
                3 => list.sort_by_cached_key(|r| format!("{};{}", r.remote, r.local).to_lowercase()),
                4 => list.sort_by_key(|r| r.dir as u8),
                5 => list.sort_by_key(|r| r.protocol),
                _ => list.sort_by_cached_key(|r| r.apps.join(" ").to_lowercase()),
            }
            if !asc {
                list.reverse();
            }
        }
        if list.is_empty() {
            empty(
                ui,
                p,
                if system {
                    "No system rules match."
                } else {
                    "No user rules yet. Use \"Add rule\" to allow or block an address or port."
                },
            );
            return;
        }
        let mut acts = vec![];
        let ctx = ui.ctx().clone();
        let multi = ctx.input(|i| i.modifiers.ctrl);
        theme::card(ui, p, |ui| {
            table(ui, if system { "sysrules" } else { "userrules" }, true)
                .column(Column::exact(30.0))
                .column(col(220.0))
                .column(col(70.0))
                .column(col(320.0))
                .column(col(90.0))
                .column(col(80.0))
                .column(Column::remainder().clip(true))
                .header(28.0, |mut h| {
                    sort_header(&mut h, p, &["", "Name", "Action", "Rule", "Direction", "Protocol", "Apps"], &[], &mut sort)
                })
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let r = &list[row.index()];
                        row.set_selected(self.selected.contains(&r.name));
                        row.col(|ui| {
                            let mut on = r.enabled;
                            if theme::tick(ui, p, &mut on).changed() {
                                acts.push(Act::ToggleRule(r.name.clone(), system, on));
                            }
                        });
                        row.col(|ui| {
                            ui.label(&r.name);
                            if r.allows_everything() {
                                theme::tag(ui, "⚠ ignored: allows everything", p.bad);
                            } else if r.allows_all_apps() && r.enabled && !system {
                                theme::tag(ui, "all apps", p.warn);
                            }
                        })
                        .1
                        .on_hover_text(if r.allows_everything() {
                            "An allow rule with no apps, addresses, ports or protocol would let every app connect anywhere, \
                             so Citadel ignores it. Edit it and tick an app, or delete it."
                        } else if r.allows_all_apps() {
                            "No app is ticked, so this allow rule lets every app through for its addresses/ports."
                        } else {
                            ""
                        });
                        row.col(|ui| {
                            if r.block {
                                theme::tag(ui, "Block", p.bad);
                            } else {
                                theme::tag(ui, "Allow", p.ok);
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(r.summary()).color(p.muted));
                        });
                        row.col(|ui| {
                            ui.label(r.dir.label());
                        });
                        row.col(|ui| {
                            ui.label(model::protocol_label(r.protocol));
                        });
                        row.col(|ui| {
                            let mut names: Vec<String> = r.apps.iter().map(|a| self.display_name(a)).collect();
                            if r.services {
                                names.push("Windows services".into());
                            }
                            ui.label(if names.is_empty() { "All apps".to_string() } else { names.join(", ") });
                        });
                        let resp = row.response();
                        if resp.clicked() {
                            acts.push(Act::Select(r.name.clone(), multi));
                        }
                        if resp.double_clicked() {
                            acts.push(Act::EditRule(r.name.clone(), system));
                        }
                        resp.container_context_menu(|ui| {
                            if ui.button(if r.enabled { "Disable rule" } else { "Enable rule" }).clicked() {
                                acts.push(Act::ToggleRule(r.name.clone(), system, !r.enabled));
                                ui.close();
                            }
                            if ui.button(if system { "View / add apps…" } else { "Edit…" }).clicked() {
                                acts.push(Act::EditRule(r.name.clone(), system));
                                ui.close();
                            }
                            if !system {
                                ui.separator();
                                if ui.button(crate::i18n::t("Delete")).clicked() {
                                    acts.push(Act::DeleteRules(vec![r.name.clone()]));
                                    ui.close();
                                }
                            }
                        });
                    });
                });
        });
        self.set_sort(if system { "sysrules" } else { "userrules" }, sort);
        self.run_acts(acts, &ctx);
    }

    // ------------------------------------------------------------ Blocklist

    /// The Blocklist tab scrolls as a whole, so every panel stays reachable however small the window.
    pub(crate) fn blocklist_view(&mut self, ui: &mut Ui, p: &Pal) {
        egui::ScrollArea::vertical()
            .id_salt("blocklist_page")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| self.blocklist_page(ui, p));
    }

    fn blocklist_page(&mut self, ui: &mut Ui, p: &Pal) {
        let mut changed = false;
        ui.columns(3, |cols| {
            for (i, g) in BlockGroup::ALL.into_iter().enumerate() {
                let ui = &mut cols[i];
                let count = self.blocklist.iter().filter(|e| e.group == g).count();
                theme::card(ui, p, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(g.label()).font(semibold(14.0)));
                    ui.label(RichText::new(format!("{count} addresses")).small().color(p.muted));
                    ui.add_space(6.0);
                    let mut v = self.profile.settings.block_state(g);
                    ui.horizontal(|ui| {
                        for (st, color) in [(0u8, p.muted), (1, p.ok), (2, p.bad)] {
                            let sel = v == st;
                            let b = egui::Button::new(
                                RichText::new(model::block_state_label(st))
                                    .font(semibold(12.5))
                                    .color(if sel { Color32::WHITE } else { p.text }),
                            )
                            .fill(if sel { color } else { p.surface2 })
                            .min_size(Vec2::new(70.0, 26.0));
                            if ui.add(b).clicked() && !sel {
                                v = st;
                                changed = true;
                            }
                        }
                    });
                    self.profile.settings.set_block_state(g, v);
                });
            }
        });
        if changed {
            self.changed(true);
        }
        ui.add_space(10.0);
        self.online_lists_card(ui, p);
        ui.add_space(10.0);
        self.toolbar(ui, |_, _| {});
        let mut list: Vec<usize> = (0..self.blocklist.len())
            .filter(|&i| self.matches(&[&self.blocklist[i].address, self.blocklist[i].group.label()]))
            .collect();
        let mut sort = self.fx.sorts.get("blocklist").copied();
        if let Some((c, asc)) = sort {
            match c {
                0 => list.sort_by_cached_key(|&i| self.blocklist[i].address.to_lowercase()),
                1 => list.sort_by_cached_key(|&i| self.blocklist[i].group.label().to_lowercase()),
                _ => list.sort_by_key(|&i| self.profile.settings.block_state(self.blocklist[i].group)),
            }
            if !asc {
                list.reverse();
            }
        }
        theme::card(ui, p, |ui| {
            // Inside the scrolling page, the long address table keeps its own scroll at a fixed height.
            table(ui, "blocklist", false)
                .max_scroll_height(360.0)
                .column(col(260.0))
                .column(col(280.0))
                .column(Column::remainder())
                .header(28.0, |mut h| sort_header(&mut h, p, &["Address", "List", "State"], &[], &mut sort))
                .body(|body| {
                    body.rows(ROW_H - 2.0, list.len(), |mut row| {
                        let e = &self.blocklist[list[row.index()]];
                        row.col(|ui| {
                            ui.monospace(&e.address);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(e.group.label()).color(p.muted));
                        });
                        row.col(|ui| {
                            let st = self.profile.settings.block_state(e.group);
                            let c = match st {
                                1 => p.ok,
                                2 => p.bad,
                                _ => p.muted,
                            };
                            theme::tag(ui, model::block_state_label(st), c);
                        });
                    });
                });
        });
        self.set_sort("blocklist", sort);
    }

    // ------------------------------------------------------------ Connections

    pub(crate) fn connections_view(&mut self, ui: &mut Ui, p: &Pal) {
        let muted = p.muted;
        self.toolbar(ui, |me, ui| {
            if ui.button(crate::i18n::t("⟳  Refresh")).clicked() {
                me.refresh_connections();
            }
            ui.label(RichText::new(crate::i18n::t("Updates every 3 seconds")).small().color(muted));
            crate::theme::check(ui, &mut me.fx.listen_only, crate::i18n::t("Open ports only"))
                .on_hover_text("Show only ports on this PC that are waiting for incoming connections");
        });
        // An open port: a TCP port listening, or a UDP port bound to this PC.
        let listen_only = self.fx.listen_only;
        let mut list: Vec<sys::Conn> = self
            .conns
            .iter()
            .filter(|c| !listen_only || c.state == "Listening" || c.protocol.starts_with("UDP"))
            .filter(|c| self.matches(&[&c.path, &c.local, &c.remote, c.protocol, c.state]))
            .cloned()
            .collect();
        if list.is_empty() {
            empty(ui, p, if self.conns_rx.is_some() { "Loading…" } else { "No connections." });
            return;
        }
        let mut sort = self.fx.sorts.get("conns").copied();
        if let Some((c, asc)) = sort {
            match c {
                0 => list.sort_by_cached_key(|x| x.path.rsplit('\\').next().unwrap_or("").to_lowercase()),
                1 => list.sort_by_key(|x| x.protocol),
                2 => list.sort_by_cached_key(|x| x.local.clone()),
                3 => list.sort_by_cached_key(|x| x.remote.clone()),
                4 => list.sort_by_key(|x| x.state),
                5 => list.sort_by_cached_key(|x| {
                    self.profile.find_app_for(&x.path).map(|i| 1 + self.profile.app_allowed(&self.profile.apps[i]) as u8).unwrap_or(0)
                }),
                _ => list.sort_by_cached_key(|x| x.path.to_lowercase()),
            }
            if !asc {
                list.reverse();
            }
        }
        let mut acts = vec![];
        let ctx = ui.ctx().clone();
        self.load_icons(&ctx, list.iter().map(|c| c.path.as_str()));
        theme::card(ui, p, |ui| {
            table(ui, "conns", true)
                .column(col(220.0))
                .column(col(64.0))
                .column(col(200.0))
                .column(col(220.0))
                .column(col(100.0))
                .column(col(80.0))
                .column(Column::remainder().clip(true))
                .header(28.0, |mut h| {
                    sort_header(&mut h, p, &["App", "Protocol", "Local", "Remote", "State", "Access", "Path"], &[], &mut sort)
                })
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let c = &list[row.index()];
                        let name = c.path.rsplit('\\').next().unwrap_or(&c.path).to_string();
                        let entry = self.profile.find_app_for(&c.path);
                        let allowed = entry.map(|i| self.profile.app_allowed(&self.profile.apps[i])).unwrap_or(false);
                        row.col(|ui| {
                            self.app_icon(ui, p, &c.path);
                            ui.label(name);
                        });
                        row.col(|ui| {
                            ui.label(c.protocol);
                        });
                        row.col(|ui| {
                            ui.monospace(&c.local);
                        });
                        row.col(|ui| {
                            ui.monospace(if c.remote.is_empty() { "—" } else { c.remote.as_str() });
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(c.state).color(p.muted));
                        });
                        row.col(|ui| {
                            if entry.is_none() {
                                ui.label(RichText::new("—").color(p.muted));
                            } else if allowed {
                                // Say when the app is allowed through an "any version" pattern.
                                let via = entry.map(|i| &self.profile.apps[i]).filter(|a| a.is_pattern());
                                match via {
                                    Some(a) => {
                                        theme::tag(ui, "Allowed · any version", p.ok);
                                        ui.label("").on_hover_text(format!("Matched by {}", a.path));
                                    }
                                    None => theme::tag(ui, "Allowed", p.ok),
                                }
                            } else {
                                theme::tag(ui, "Blocked", p.bad);
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&c.path).color(p.muted));
                        });
                        let path = c.path.clone();
                        let real = path.contains('\\');
                        let summary = format!("{} {} {} {} {}", path, c.protocol, c.local, c.remote, c.state);
                        row.response().container_context_menu(|ui| {
                            if ui.add_enabled(real, egui::Button::new(crate::i18n::t("Allow network access"))).clicked() {
                                acts.push(Act::Toggle(path.clone(), true));
                                ui.close();
                            }
                            if ui.add_enabled(real, egui::Button::new(crate::i18n::t("Block network access"))).clicked() {
                                acts.push(Act::Toggle(path.clone(), false));
                                ui.close();
                            }
                            if real {
                                if ui.button(crate::i18n::t("Check access…")).clicked() {
                                    acts.push(Act::CheckAccess(path.clone()));
                                    ui.close();
                                }
                                let has_timer = entry.map(|i| self.profile.apps[i].timer_end.is_some()).unwrap_or(false);
                                timer_menu(ui, &mut acts, &path, has_timer);
                            }
                            research_menu(ui, &path);
                            if ui.add_enabled(real && entry.is_none(), egui::Button::new(crate::i18n::t("Add to apps list"))).clicked() {
                                acts.push(Act::AddApp(path.clone()));
                                ui.close();
                            }
                            ui.separator();
                            if ui.add_enabled(real, egui::Button::new(crate::i18n::t("Open containing folder"))).clicked() {
                                acts.push(Act::Open(path.clone()));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Copy")).clicked() {
                                acts.push(Act::Copy(summary.clone()));
                                ui.close();
                            }
                        });
                    });
                });
        });
        self.set_sort("conns", sort);
        self.run_acts(acts, &ctx);
    }

    // ------------------------------------------------------------ Log

    pub(crate) fn log_view(&mut self, ui: &mut Ui, p: &Pal) {
        self.toolbar(ui, |me, ui| {
            if ui.button(crate::i18n::t("Clear")).clicked() {
                if me.profile.settings.confirm_log_clear {
                    me.confirm = Some(Confirm::ClearLog);
                } else {
                    me.log.clear();
                    let _ = std::fs::write(model::log_path(), b"");
                }
            }
            let encrypted = me.profile.settings.encrypt_log;
            if ui
                .button(if encrypted { "Export log…" } else { "Open log file" })
                .on_hover_text(if encrypted { "The log file is encrypted; this saves a readable copy" } else { "Open the log file" })
                .clicked()
            {
                let path = model::log_path();
                if path.exists() && encrypted {
                    if let Some(dest) = sys::file_dialog(true, "Export log", "Log (*.csv)|*.csv", "csv") {
                        let text = std::fs::read(&path).map(|b| sys::log_text(&b)).unwrap_or_default();
                        match std::fs::write(&dest, text) {
                            Ok(()) => me.say("Log exported (readable copy).", false),
                            Err(e) => me.say(format!("Couldn't save: {e}"), true),
                        }
                    }
                } else if path.exists() {
                    sys::open_file(&path.to_string_lossy());
                } else {
                    me.say("There is no log file yet. Turn on \"Write to a file\" first.", false);
                }
            }
            if crate::theme::check(ui, &mut me.profile.settings.log_enabled, crate::i18n::t("Write to a file")).changed() {
                me.changed(false);
            }
            if crate::theme::check(ui, &mut me.profile.settings.log_allowed, crate::i18n::t("Show allowed connections"))
                .on_hover_text("Also list connections Windows let through (not this PC talking to itself)")
                .changed()
            {
                me.changed(false);
                me.apply_log_allowed();
            }
            crate::theme::check(ui, &mut me.fx.only_citadel, crate::i18n::t("Only Citadel's blocks"))
                .on_hover_text("Hide packets blocked by Windows Firewall or other filters");
        });
        if self.monitor.is_none() {
            let msg = format!(
                "Blocked packets show up here while Citadel runs as administrator (packet watch: {}).",
                self.monitor_error.clone().unwrap_or_default()
            );
            empty(ui, p, &msg);
            return;
        }
        let only_citadel = self.fx.only_citadel;
        let log_allowed = self.profile.settings.log_allowed;
        let mut list: Vec<usize> = (0..self.log.len())
            .filter(|&i| {
                let r = &self.log[i];
                let name = crate::app::log_app_name(&r.path).0;
                (!r.allowed || log_allowed)
                    && (!only_citadel || !r.filter.starts_with("Other filter"))
                    && self.matches(&[&r.path, &name, &r.remote, &r.local, &r.filter])
            })
            .collect();
        if list.is_empty() {
            empty(ui, p, if log_allowed { "Nothing logged yet." } else { "Nothing blocked yet." });
            return;
        }
        let mut sort = self.fx.log_sort;
        if let Some((c, asc)) = sort {
            let log = &self.log;
            match c {
                0 => list.sort_by_key(|&i| log[i].time),
                1 => list.sort_by_cached_key(|&i| crate::app::log_app_name(&log[i].path).0.to_lowercase()),
                2 => list.sort_by_key(|&i| log[i].inbound),
                3 => list.sort_by_cached_key(|&i| log[i].remote.clone()),
                4 => list.sort_by_cached_key(|&i| log[i].local.clone()),
                5 => list.sort_by_key(|&i| log[i].protocol),
                _ => list.sort_by_cached_key(|&i| log[i].filter.to_lowercase()),
            }
            if !asc {
                list.reverse();
            }
        }
        let mut acts = vec![];
        let ctx = ui.ctx().clone();
        let paths: Vec<String> = list.iter().map(|&i| self.log[i].path.clone()).collect();
        self.load_icons(&ctx, paths.iter().map(|s| s.as_str()));
        theme::card(ui, p, |ui| {
            // Sized so every column (including Filter) fits even at larger text sizes.
            table(ui, "log2", true)
                .column(col(118.0))
                .column(col(165.0))
                .column(col(72.0))
                .column(col(165.0))
                .column(col(155.0))
                .column(col(58.0))
                .column(Column::remainder().at_least(110.0).clip(true))
                .header(28.0, |mut h| {
                    for (c, t) in ["Date", "App", "Direction", "Remote", "Local", "Protocol", "Filter"].iter().enumerate() {
                        h.col(|ui| {
                            let arrow = match sort {
                                Some((sc, true)) if sc == c => " ▲",
                                Some((sc, false)) if sc == c => " ▼",
                                _ => "",
                            };
                            let r = ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(format!("{}{arrow}", crate::i18n::t(t))).font(semibold(12.5)).color(p.muted),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text("Click to sort A–Z, again for Z–A, a third time for newest first");
                            if r.clicked() {
                                sort = match sort {
                                    Some((sc, true)) if sc == c => Some((c, false)),
                                    Some((sc, false)) if sc == c => None,
                                    _ => Some((c, true)),
                                };
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(ROW_H, list.len(), |mut row| {
                        let r = &self.log[list[row.index()]];
                        row.col(|ui| {
                            ui.label(RichText::new(fmt_time(r.time)).color(p.muted));
                        });
                        row.col(|ui| {
                            let (name, hover) = crate::app::log_app_name(&r.path);
                            self.app_icon(ui, p, &r.path);
                            ui.label(name).on_hover_text(hover);
                        });
                        row.col(|ui| {
                            ui.label(if r.inbound { "Inbound" } else { "Outbound" });
                        });
                        row.col(|ui| {
                            ui.monospace(&r.remote);
                        });
                        row.col(|ui| {
                            ui.monospace(&r.local);
                        });
                        row.col(|ui| {
                            ui.label(model::protocol_label(r.protocol));
                        });
                        row.col(|ui| {
                            if r.allowed {
                                theme::tag(ui, "Allowed", p.ok);
                            }
                            ui.label(RichText::new(&r.filter).color(p.muted));
                        });
                        let path = r.path.clone();
                        let remote = r.remote.clone();
                        let allowed_row = r.allowed;
                        row.response().container_context_menu(|ui| {
                            let real = path.contains('\\');
                            let label = if allowed_row { "Block network access" } else { "Allow network access" };
                            if ui.add_enabled(real, egui::Button::new(label)).clicked() {
                                acts.push(Act::Toggle(path.clone(), !allowed_row));
                                ui.close();
                            }
                            if real {
                                if ui.button(RichText::new(crate::i18n::t("Show in list")).strong()).clicked() {
                                    acts.push(Act::ShowInList(path.clone()));
                                    ui.close();
                                }
                                if ui.button(crate::i18n::t("Check access…")).clicked() {
                                    acts.push(Act::CheckAccess(path.clone()));
                                    ui.close();
                                }
                                let has_timer = self
                                    .profile
                                    .find_app_for(&path)
                                    .map(|i| self.profile.apps[i].timer_end.is_some())
                                    .unwrap_or(false);
                                timer_menu(ui, &mut acts, &path, has_timer);
                                research_menu(ui, &path);
                                ui.separator();
                            }
                            if ui.button(crate::i18n::t("Create rule for this address…")).clicked() {
                                let addr = remote
                                    .rsplit_once(':')
                                    .map(|x| x.0.trim_matches(['[', ']']).to_string())
                                    .unwrap_or_default();
                                acts.push(Act::NewRule(if real { Some(path.clone()) } else { None }, addr));
                                ui.close();
                            }
                            if ui.button(crate::i18n::t("Copy")).clicked() {
                                acts.push(Act::Copy(format!("{path} {remote}")));
                                ui.close();
                            }
                        });
                    });
                });
        });
        self.fx.log_sort = sort;
        self.run_acts(acts, &ctx);
    }
}

/// "What is this program?" and "Check on VirusTotal" for the right-click menus of any app that
/// has a real file path.
pub(crate) fn research_menu(ui: &mut Ui, path: &str) {
    if !path.contains('\\') {
        return;
    }
    ui.separator();
    if ui
        .button(crate::i18n::t("🔎 What is this program? (web search)"))
        .on_hover_text("Opens a web search for this file's name in your browser")
        .clicked()
    {
        sys::open_file(&crate::about::search_url(path));
        ui.close();
    }
    match crate::about::file_hash(path) {
        Some(Some(h)) => {
            if ui
                .button(crate::i18n::t("🛡 Check on VirusTotal"))
                .on_hover_text(
                    "Opens VirusTotal in your browser with this file's fingerprint (SHA-256). Only the fingerprint is used, not the file. \"Not found\" there means nobody has uploaded this file yet.",
                )
                .clicked()
            {
                sys::open_file(&crate::about::virustotal_url(&h));
                ui.close();
            }
        }
        Some(None) => {}
        None => {
            ui.add_enabled(false, egui::Button::new("🛡 Check on VirusTotal (preparing fingerprint…)"));
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
        }
    }
}

/// The Timer submenu: allow an app for a while; when it runs out the app is blocked again.
fn timer_menu(ui: &mut Ui, acts: &mut Vec<Act>, path: &str, has_timer: bool) {
    ui.menu_button("Timer", |ui| {
        if crate::theme::radio(ui, !has_timer, "Disable timer").clicked() {
            if has_timer {
                acts.push(Act::Timer(path.to_string(), 0));
            }
            ui.close();
        }
        ui.separator();
        for (secs, label) in TIMERS {
            if ui.button(label).on_hover_text(format!("Allow network access for {label}")).clicked() {
                acts.push(Act::Timer(path.to_string(), secs));
                ui.close();
            }
        }
    });
}
