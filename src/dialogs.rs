// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's pop-ups: blocked-connection notice, rule editor, settings,
//! about box, confirmations and the short status message.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Vec2};

use crate::app::{fmt_time, hint, tab_brief, CitadelApp, Confirm, Tab, TABS};
use crate::model::{self, AppKind, BlockGroup, Direction};
use crate::sys;
use crate::theme::{self, semibold, Pal};

impl CitadelApp {
    pub(crate) fn notice_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(n) = self.notices.front() else { return };
        let name = self.display_name(&n.path);
        let more = self.notices.len() - 1;
        let mut action: Option<u8> = None;
        egui::Window::new("notice")
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -44.0))
            .fixed_size(Vec2::new(380.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(14))
                    .shadow(egui::Shadow { offset: [0, 6], blur: 24, spread: 0, color: Color32::from_black_alpha(60) }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::draw_logo(ui, 22.0, p.bad);
                    ui.label(RichText::new(crate::i18n::t("Network connection was blocked")).font(semibold(14.0)));
                    if more > 0 {
                        theme::tag(ui, &format!("+{more}"), p.muted);
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new(&name).font(semibold(15.0)));
                ui.label(RichText::new(&n.path).small().color(p.muted));
                ui.add_space(4.0);
                // What is this program? Read from the file itself, plus the signature check.
                let info = crate::about::file_info(&n.path);
                if !info.description.is_empty() {
                    ui.label(RichText::new(&info.description).font(semibold(13.0)));
                }
                let mut by = info.company.clone();
                if !info.version.is_empty() {
                    if !by.is_empty() {
                        by.push_str("  ·  ");
                    }
                    by.push_str(&format!("v{}", info.version));
                }
                if !by.is_empty() {
                    ui.label(RichText::new(by).small().color(p.muted));
                }
                ui.label(RichText::new(&info.kind).small().color(p.muted));
                match crate::sig::status(&n.path) {
                    Some(crate::sig::Trust::Signed(who)) => {
                        ui.label(RichText::new(format!("✔ Signed by {who}")).small().color(p.ok));
                    }
                    Some(t) => {
                        let msg = crate::sig::warning(&n.path, &t).unwrap_or_else(|| "Not digitally signed".into());
                        ui.label(RichText::new(format!("⚠ {msg}")).small().color(p.warn));
                    }
                    None => {
                        ui.label(RichText::new("Checking the signature…").small().color(p.muted));
                        ui.ctx().request_repaint_after(Duration::from_millis(400));
                    }
                }
                ui.add_space(4.0);
                egui::Grid::new("notice_grid").num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
                    ui.label(RichText::new(crate::i18n::t("Address")).color(p.muted));
                    ui.monospace(&n.remote);
                    ui.end_row();
                    match crate::about::host_name(&n.remote) {
                        Some(Some(h)) => {
                            ui.label(RichText::new("Name").color(p.muted));
                            ui.label(RichText::new(h).small());
                            ui.end_row();
                        }
                        Some(None) => {}
                        None => {
                            ui.label(RichText::new("Name").color(p.muted));
                            ui.label(RichText::new("looking up…").small().color(p.muted));
                            ui.end_row();
                            ui.ctx().request_repaint_after(Duration::from_millis(400));
                        }
                    }
                    ui.label(RichText::new(crate::i18n::t("Port")).color(p.muted));
                    ui.label(format!("{} ({})", n.port, model::protocol_label(n.protocol)));
                    ui.end_row();
                    ui.label(RichText::new(crate::i18n::t("Direction")).color(p.muted));
                    ui.label(if n.inbound { "Inbound" } else { "Outbound" });
                    ui.end_row();
                    ui.label(RichText::new(crate::i18n::t("Date")).color(p.muted));
                    ui.label(fmt_time(n.time));
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Allow", p.ok).on_hover_text("Allow network access forever").clicked() {
                        action = Some(1);
                    }
                    if ui
                        .add(egui::Button::new(RichText::new(crate::i18n::t("Block")).color(p.bad)).min_size(Vec2::new(80.0, 32.0)))
                        .on_hover_text("Block network access forever")
                        .clicked()
                    {
                        action = Some(2);
                    }
                    if ui
                        .add(egui::Button::new(crate::i18n::t("Later")).min_size(Vec2::new(70.0, 32.0)))
                        .on_hover_text("Ignore and ask me later")
                        .clicked()
                    {
                        action = Some(0);
                    }
                });
                ui.horizontal(|ui| {
                    if ui.link("Allow for 30 minutes").clicked() {
                        action = Some(3);
                    }
                    if ui.link("Create rule…").clicked() {
                        action = Some(4);
                    }
                    if ui.link("Don't notify for this app").clicked() {
                        action = Some(5);
                    }
                });
                ui.horizontal(|ui| {
                    if ui.link("🔎 What is this program? (web search)").clicked() {
                        action = Some(6);
                    }
                    match crate::about::file_hash(&n.path) {
                        Some(Some(_)) => {
                            if ui
                                .link("🛡 Check on VirusTotal")
                                .on_hover_text(
                                    "Opens VirusTotal in your browser with this file's fingerprint (SHA-256). \
                                     Only the fingerprint is used, not the file. \"Not found\" there means nobody has uploaded this file yet.",
                                )
                                .clicked()
                            {
                                action = Some(7);
                            }
                        }
                        Some(None) => {}
                        None => {
                            ui.label(RichText::new("preparing fingerprint…").small().color(p.muted));
                            ui.ctx().request_repaint_after(Duration::from_millis(400));
                        }
                    }
                });
            });
        if action == Some(6) || action == Some(7) {
            if let Some(n) = self.notices.front() {
                if action == Some(6) {
                    sys::open_file(&crate::about::search_url(&n.path));
                } else if let Some(Some(h)) = crate::about::file_hash(&n.path) {
                    sys::open_file(&crate::about::virustotal_url(&h));
                }
            }
            return;
        }
        // With the password lock on, "Later" still works; anything that changes rules asks to unlock.
        if matches!(action, Some(a) if a != 0) && self.locked() {
            self.fx.unlock_open = true;
            return;
        }
        if let Some(a) = action {
            let n = self.notices.pop_front().unwrap();
            match a {
                1 => self.set_app(&n.path, true),
                2 => {
                    let i = self.profile.add_app(&n.path);
                    self.profile.apps[i].enabled = false;
                    self.profile.apps[i].no_notify = true;
                    self.changed(true);
                }
                3 => self.set_timer(&n.path, 1800),
                4 => {
                    let addr = n.remote.trim_matches(['[', ']']).to_string();
                    self.new_rule_for(Some(&n.path), &addr);
                }
                5 => {
                    let i = self.profile.add_app(&n.path);
                    self.profile.apps[i].no_notify = true;
                    self.changed(false);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn rule_editor(&mut self, ctx: &egui::Context, p: &Pal) {
        if self.editor.is_none() {
            return;
        }
        let app_list: Vec<(String, String)> = self
            .profile
            .apps
            .iter()
            .map(|a| (a.path.clone(), self.display_name(&a.path)))
            .collect();
        let mut save = false;
        let mut cancel = false;
        let ed = self.editor.as_mut().unwrap();
        let title = if ed.system {
            "System rule"
        } else if ed.original.is_some() {
            "Edit rule"
        } else {
            "Create rule"
        };
        let mut open = ed.open;
        egui::Window::new(RichText::new(title).font(semibold(15.0)))
            .id(egui::Id::new("rule_editor"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(Vec2::new(580.0, 560.0))
            .show(ctx, |ui| {
                let ro = ed.system;
                // The form scrolls; Confirm / Cancel stay in view even on a small screen or large text.
                let max_h = (ctx.content_rect().height() - 230.0).clamp(160.0, 760.0);
                egui::ScrollArea::vertical().id_salt("rule_body").max_height(max_h).auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("rule_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(crate::i18n::t("Name"));
                    ui.add_enabled(!ro, egui::TextEdit::singleline(&mut ed.rule.name).desired_width(f32::INFINITY));
                    ui.end_row();
                    ui.label(crate::i18n::t("Action"));
                    ui.add_enabled_ui(!ro, |ui| {
                        ui.horizontal(|ui| {
                            crate::theme::radio_value(ui, &mut ed.rule.block, false, "Allow");
                            crate::theme::radio_value(ui, &mut ed.rule.block, true, "Block");
                        });
                    });
                    ui.end_row();
                    ui.label(crate::i18n::t("Direction"));
                    ui.add_enabled_ui(!ro, |ui| {
                        egui::ComboBox::from_id_salt("dir")
                            .selected_text(ed.rule.dir.label())
                            .show_ui(ui, |ui| {
                                for d in [Direction::Outbound, Direction::Inbound, Direction::Both] {
                                    ui.selectable_value(&mut ed.rule.dir, d, d.label());
                                }
                            });
                    });
                    ui.end_row();
                    ui.label(crate::i18n::t("Protocol"));
                    ui.add_enabled_ui(!ro, |ui| {
                        egui::ComboBox::from_id_salt("proto")
                            .selected_text(model::protocol_label(ed.rule.protocol))
                            .show_ui(ui, |ui| {
                                for pr in model::PROTOCOLS {
                                    ui.selectable_value(&mut ed.rule.protocol, pr, model::protocol_label(pr));
                                }
                            });
                    });
                    ui.end_row();
                    ui.label(crate::i18n::t("Family (ports only)"));
                    ui.add_enabled_ui(!ro, |ui| {
                        egui::ComboBox::from_id_salt("fam")
                            .selected_text(match ed.rule.family {
                                4 => "IPv4",
                                6 => "IPv6",
                                _ => "Any",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut ed.rule.family, 0, crate::i18n::t("Any"));
                                ui.selectable_value(&mut ed.rule.family, 4, crate::i18n::t("IPv4"));
                                ui.selectable_value(&mut ed.rule.family, 6, crate::i18n::t("IPv6"));
                            });
                    });
                    ui.end_row();
                    ui.label(crate::i18n::t("Remote"));
                    ui.add_enabled(
                        !ro,
                        egui::TextEdit::singleline(&mut ed.rule.remote)
                            .hint_text("e.g. 443;8000-8080;1.2.3.4;10.0.0.0/8;example.com:443")
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                    ui.label(crate::i18n::t("Local"));
                    ui.add_enabled(
                        !ro,
                        egui::TextEdit::singleline(&mut ed.rule.local)
                            .hint_text("e.g. 3389")
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                    ui.label(crate::i18n::t("Enabled"));
                    crate::theme::check(ui, &mut ed.rule.enabled, crate::i18n::t("Enable rule"));
                    ui.end_row();
                });
                ui.label(
                    RichText::new(crate::i18n::t("If you leave fields blank, the rule applies to any address and port."))
                        .small()
                        .color(p.muted),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::i18n::t("Apps")).font(semibold(13.5)));
                    ui.label(
                        RichText::new(crate::i18n::t("With no apps selected, the rule applies to all apps."))
                            .small()
                            .color(p.muted),
                    );
                });
                ui.add(
                    egui::TextEdit::singleline(&mut ed.app_search)
                        .hint_text(crate::i18n::t("Filter apps"))
                        .desired_width(f32::INFINITY),
                );
                egui::ScrollArea::vertical().max_height(180.0).auto_shrink([false, true]).show(ui, |ui| {
                    let q = ed.app_search.to_lowercase();
                    let mut paths = app_list.clone();
                    for a in &ed.rule.apps {
                        if !paths.iter().any(|x| x.0.eq_ignore_ascii_case(a)) {
                            paths.push((a.clone(), a.clone()));
                        }
                    }
                    for (path, name) in paths {
                        if !q.is_empty() && !path.to_lowercase().contains(&q) && !name.to_lowercase().contains(&q) {
                            continue;
                        }
                        let mut on = ed.rule.apps.iter().any(|a| a.eq_ignore_ascii_case(&path));
                        let label = if name == path { name.clone() } else { format!("{name}   —   {path}") };
                        if crate::theme::check(ui, &mut on, label).changed() {
                            if on {
                                ed.rule.apps.push(path.clone());
                            } else {
                                ed.rule.apps.retain(|a| !a.eq_ignore_ascii_case(&path));
                            }
                        }
                    }
                });
                if ed.rule.services {
                    ui.label(RichText::new(crate::i18n::t("Also applies to Windows services.")).small().color(p.muted));
                }
                // Allow rules without apps reach every app: say so while editing.
                if !ed.system && ed.rule.allows_all_apps() && !ed.rule.allows_everything() {
                    ui.colored_label(
                        p.warn,
                        "⚠ No app ticked: this allow rule lets every app through for these addresses/ports.",
                    );
                }
                });
                if let Some(e) = &ed.error {
                    ui.colored_label(p.bad, e);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, if ed.original.is_some() || ed.system { "Save" } else { "Confirm" }, p.accent).clicked() {
                        save = true;
                    }
                    if ui.add(egui::Button::new(crate::i18n::t("Cancel")).min_size(Vec2::new(90.0, 32.0))).clicked() {
                        cancel = true;
                    }
                });
            });
        ed.open = open;
        if !open {
            cancel = true;
        }
        if save {
            self.save_editor();
        } else if cancel {
            self.editor = None;
        }
    }

    fn save_editor(&mut self) {
        let Some(ed) = self.editor.as_mut() else { return };
        ed.rule.name = ed.rule.name.trim().to_string();
        let check = model::parse_list(&ed.rule.remote).and_then(|_| model::parse_list(&ed.rule.local));
        let dup = !ed.system
            && self
                .profile
                .user_rules
                .iter()
                .any(|r| r.name == ed.rule.name && Some(&r.name) != ed.original.as_ref());
        if ed.rule.name.is_empty() {
            ed.error = Some("Give the rule a name.".into());
            return;
        }
        if !ed.system && ed.rule.allows_everything() {
            ed.error = Some(
                "This would let every app connect anywhere and switch blocking off. Tick at least one app, \
                 or add an address, port or protocol."
                    .into(),
            );
            return;
        }
        if dup {
            ed.error = Some("A rule with this name already exists.".into());
            return;
        }
        if let Err(e) = check {
            ed.error = Some(format!("Syntax error in rule! {e}"));
            return;
        }
        let ed = self.editor.take().unwrap();
        if ed.system {
            let base = model::builtin_rules()
                .0
                .into_iter()
                .find(|r| r.name == ed.rule.name)
                .map(|r| r.apps)
                .unwrap_or_default();
            let extra: Vec<String> = ed
                .rule
                .apps
                .iter()
                .filter(|a| !base.iter().any(|b| b.eq_ignore_ascii_case(a)))
                .cloned()
                .collect();
            self.profile.system_rule_apps.insert(ed.rule.name.clone(), extra);
            self.profile.system_rules.insert(ed.rule.name.clone(), ed.rule.enabled);
        } else if let Some(orig) = &ed.original {
            if let Some(r) = self.profile.user_rules.iter_mut().find(|r| &r.name == orig) {
                *r = ed.rule.clone();
            }
        } else {
            self.profile.user_rules.push(ed.rule.clone());
            self.tab = Tab::UserRules;
        }
        self.say(format!("Rule \"{}\" saved.", ed.rule.name), false);
        self.changed(true);
    }

    pub(crate) fn settings_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.settings_open {
            return;
        }
        let mut open = true;
        let mut ok = false;
        let mut cancel = false;
        let mut changed = false;
        let mut reapply = false;
        let mut allowed_changed = false;
        if self.fx.settings_backup.is_none() {
            self.fx.settings_backup = Some(self.profile.settings.clone());
        }
        let pages = ["General", "Filtering", "Blocklist", "Notifications", "Packets log", "Protection"];
        egui::Window::new(RichText::new(crate::i18n::t("Settings")).font(semibold(15.0)))
            .id(egui::Id::new("settings"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(680.0, 540.0))
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(150.0);
                        for (i, name) in pages.iter().enumerate() {
                            let sel = self.settings_page == i;
                            let b = egui::Button::new(RichText::new(*name).color(if sel { p.accent } else { p.text }))
                                .fill(if sel { p.accent.gamma_multiply(0.12) } else { Color32::TRANSPARENT })
                                .stroke(Stroke::NONE)
                                .min_size(Vec2::new(150.0, 30.0));
                            if ui.add(b).clicked() {
                                self.settings_page = i;
                            }
                        }
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        ui.label(RichText::new(pages[self.settings_page]).font(semibold(16.0)));
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical()
                            .id_salt(("settings_scroll", self.settings_page))
                            .auto_shrink([false, false])
                            .max_height(395.0)
                            .show(ui, |ui| {
                        let s = &mut self.profile.settings;
                        match self.settings_page {
                            0 => {
                                ui.horizontal(|ui| {
                                    ui.label(crate::i18n::t("Text size"));
                                    let mut pct = (s.zoom * 100.0).round();
                                    if ui
                                        .add(egui::Slider::new(&mut pct, 75.0..=250.0).step_by(5.0).suffix("%"))
                                        .changed()
                                    {
                                        s.zoom = pct / 100.0;
                                        changed = true;
                                    }
                                });
                                changed |= crate::theme::check(ui, &mut s.encrypt_profile, crate::i18n::t("Encrypt the saved profile (recommended)"))
                                    .changed();
                                hint(
                                    ui,
                                    p,
                                    "Your apps, rules and settings are stored encrypted; only your Windows account on this PC can read them.",
                                );
                                changed |= crate::theme::check(ui, &mut s.always_on_top, crate::i18n::t("Always on top")).changed();
                                changed |= crate::theme::check(ui, &mut s.show_filenames, crate::i18n::t("Show filenames only")).changed();
                                changed |= crate::theme::check(ui, &mut s.show_search_bar, crate::i18n::t("Show search bar")).changed();
                                changed |= crate::theme::check(ui, &mut s.tab_hints, crate::i18n::t("Show tab hints")).changed();
                                ui.horizontal(|ui| {
                                    ui.label(crate::i18n::t("Theme"));
                                    egui::ComboBox::from_id_salt("theme")
                                        .selected_text(crate::i18n::t(match s.dark_theme {
                                            None => "Follow Windows",
                                            Some(true) => "Dark",
                                            Some(false) => "Light",
                                        }))
                                        .show_ui(ui, |ui| {
                                            changed |= ui.selectable_value(&mut s.dark_theme, None, crate::i18n::t("Follow Windows")).changed();
                                            changed |= ui.selectable_value(&mut s.dark_theme, Some(false), crate::i18n::t("Light")).changed();
                                            changed |= ui.selectable_value(&mut s.dark_theme, Some(true), crate::i18n::t("Dark")).changed();
                                        });
                                });
                                ui.horizontal(|ui| {
                                    ui.label(crate::i18n::t("Language"));
                                    let shown = crate::i18n::LANGS.iter().find(|l| l.0 == s.language).map(|l| l.1).unwrap_or("English");
                                    egui::ComboBox::from_id_salt("language").selected_text(shown).show_ui(ui, |ui| {
                                        for l in crate::i18n::LANGS {
                                            changed |= ui.selectable_value(&mut s.language, l.0.to_string(), l.1).changed();
                                        }
                                    });
                                });
                                ui.add_space(8.0);
                                ui.label(RichText::new(crate::i18n::t("Startup")).font(semibold(13.5)));
                                let mut on = *self.fx.autostart.get_or_insert_with(crate::extras::autostart_on);
                                if crate::theme::check(ui, &mut on, crate::i18n::t("Start Citadel when Windows starts")).changed() {
                                    match crate::extras::set_autostart(on) {
                                        Ok(()) => {
                                            self.fx.autostart = Some(on);
                                            self.fx.autostart_err = None;
                                        }
                                        Err(e) => self.fx.autostart_err = Some(e),
                                    }
                                }
                                if let Some(e) = &self.fx.autostart_err {
                                    ui.colored_label(p.bad, format!("Couldn't change the start-up setting: {e}"));
                                }
                                hint(
                                    ui,
                                    p,
                                    "Citadel starts quietly in the tray when you sign in, with full rights and no prompt. Needs administrator rights to change.",
                                );
                                ui.add_space(8.0);
                                ui.label(RichText::new(crate::i18n::t("Program signatures")).font(semibold(13.5)));
                                changed |= crate::theme::check(ui, &mut s.check_signatures, crate::i18n::t("Warn about unsigned or disguised programs")).changed();
                                hint(
                                    ui,
                                    p,
                                    "Windows checks each allowed program's digital signature on this PC (nothing is sent anywhere). A ⚠ appears next to programs that are unsigned, have a broken signature, or are named like a core Windows file but sit somewhere else.",
                                );
                                ui.add_space(8.0);
                                ui.label(RichText::new(crate::i18n::t("Updates")).font(semibold(13.5)));
                                changed |= crate::theme::check(ui, &mut s.check_updates, crate::i18n::t("Check for a new version of Citadel")).changed();
                                hint(
                                    ui,
                                    p,
                                    "Asks github.com for the newest release when Citadel starts and every few hours. Nothing is installed unless you run the installer yourself.",
                                );
                                ui.horizontal(|ui| {
                                    if ui.button(crate::i18n::t("Check now")).clicked() {
                                        self.fx.update_now = true;
                                        self.fx.update_manual = true;
                                    }
                                    ui.label(RichText::new(format!("Installed: {}", env!("CARGO_PKG_VERSION"))).color(p.muted));
                                });
                                ui.add_space(8.0);
                                ui.label(RichText::new(crate::i18n::t("Confirmations")).font(semibold(13.5)));
                                changed |= crate::theme::check(ui, &mut s.confirm_exit, crate::i18n::t("Show confirmation dialog on exit")).changed();
                                changed |= crate::theme::check(ui, &mut s.confirm_exit_timer, crate::i18n::t("Show confirmation dialog on exit when timers are active"))
                                    .changed();
                                changed |= crate::theme::check(ui, &mut s.confirm_log_clear, crate::i18n::t("Confirm when clearing the log")).changed();
                                changed |= crate::theme::check(ui, &mut s.confirm_allow, crate::i18n::t("Confirm when allowing an app")).changed();
                            }
                            1 => {
                                let mut r = false;
                                r |= crate::theme::check(ui, &mut s.block_outbound, crate::i18n::t("Block outbound connections for all")).changed();
                                hint(ui, p, "Only apps you allow (and rules) can connect out. Recommended.");
                                r |= crate::theme::check(ui, &mut s.block_inbound, crate::i18n::t("Block inbound connections for all")).changed();
                                hint(ui, p, "Nothing can connect in unless a rule allows it.");
                                r |= crate::theme::check(ui, &mut s.allow_loopback, crate::i18n::t("Allow loopback connections for all")).changed();
                                hint(ui, p, "Allows this computer and the local network (127.x, 10.x, 192.168.x ...).");
                                r |= crate::theme::check(ui, &mut s.allow_ipv6, crate::i18n::t("Allow IPv6 for all")).changed();
                                r |= crate::theme::check(ui, &mut s.internal_rules_disabled, crate::i18n::t("Turn off system rules")).changed();
                                hint(ui, p, "System rules keep DNS, DHCP and Windows services working.");
                                ui.add_space(6.0);
                                ui.label(RichText::new(crate::i18n::t("After Citadel closes")).font(semibold(13.5)));
                                r |= crate::theme::radio_value(ui, &mut s.permanent, true, "Permanent rules: they keep working until you disable them.")
                                    .changed();
                                r |= crate::theme::radio_value(ui, &mut s.permanent, false, "Temporary rules: they are reset at the next restart.")
                                    .changed();
                                if r {
                                    changed = true;
                                    reapply = true;
                                }
                            }
                            2 => {
                                for g in BlockGroup::ALL {
                                    ui.label(RichText::new(g.label()).font(semibold(13.5)));
                                    let mut v = s.block_state(g);
                                    ui.horizontal(|ui| {
                                        for st in [0u8, 1, 2] {
                                            if crate::theme::radio_value(ui, &mut v, st, model::block_state_label(st)).changed() {
                                                changed = true;
                                                reapply = true;
                                            }
                                        }
                                    });
                                    s.set_block_state(g, v);
                                    ui.add_space(4.0);
                                }
                            }
                            3 => {
                                changed |= crate::theme::check(ui, &mut s.notifications, crate::i18n::t("Enable notifications")).changed();
                                changed |= crate::theme::check(ui, &mut s.notifications_sound, crate::i18n::t("Enable notifications sound")).changed();
                                changed |= crate::theme::check(ui, &mut s.notifications_fullscreen_silent, crate::i18n::t("Stay quiet when a full screen app is in front"))
                                    .changed();
                                changed |= crate::theme::check(ui, &mut s.notifications_raise, "Show Citadel when a new app is blocked while it is minimised or in the tray")
                                    .changed();
                                ui.horizontal(|ui| {
                                    ui.label(crate::i18n::t("Time between similar notifications (sec.):"));
                                    changed |= ui
                                        .add(egui::DragValue::new(&mut s.notifications_timeout).range(0..=604_800))
                                        .changed();
                                });
                            }
                            5 => {
                                let (c, r) = self.protection_page(ui, p);
                                changed |= c;
                                reapply |= r;
                            }
                            _ => {
                                changed |= crate::theme::check(ui, &mut s.log_enabled, crate::i18n::t("Write blocked packets to a log file")).changed();
                                changed |= crate::theme::check(ui, &mut s.encrypt_log, crate::i18n::t("Encrypt the log file (recommended)")).changed();
                                hint(
                                    ui,
                                    p,
                                    "Encrypted with Windows data protection: only your Windows account on this PC can read it. \
                                     Use Export log… on the Packets log tab for a readable copy.",
                                );
                                if crate::theme::check(ui, &mut s.log_allowed, crate::i18n::t("Also list allowed connections (not this PC talking to itself)")).changed() {
                                    changed = true;
                                    allowed_changed = true;
                                }
                                ui.horizontal(|ui| {
                                    ui.label(crate::i18n::t("Maximum log size (kB):"));
                                    changed |= ui.add(egui::DragValue::new(&mut s.log_size_kb).range(0..=1_048_576)).changed();
                                });
                                hint(ui, p, &format!("Log file: {}", model::log_path().display()));
                            }
                        }
                            });
                    });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, &crate::i18n::t("OK"), p.accent).clicked() {
                        ok = true;
                    }
                    if ui.button(crate::i18n::t("Cancel")).clicked() {
                        cancel = true;
                    }
                    ui.label(RichText::new(crate::i18n::t("Cancel undoes this visit's changes.")).small().color(p.muted));
                });
            });
        if changed {
            self.apply_theme(ctx);
            self.changed(reapply);
        }
        if allowed_changed {
            self.apply_log_allowed();
        }
        if ok {
            open = false;
            self.fx.settings_backup = None;
        } else if cancel || !open {
            if let Some(b) = self.fx.settings_backup.take() {
                self.profile.settings = b;
                self.apply_theme(ctx);
                self.changed(true);
                self.apply_log_allowed();
            }
            open = false;
        }
        self.settings_open = open;
    }

    /// Export window (password-protected by default) and the password prompt for protected imports.
    pub(crate) fn transfer_window(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(t) = self.transfer.as_mut() else { return };
        let mut open = true;
        let mut go = false;
        let mut cancel = false;
        let title = if t.export { "Export profile" } else { "Import protected profile" };
        egui::Window::new(RichText::new(title).font(semibold(15.0)))
            .id(egui::Id::new("transfer_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(460.0, 0.0))
            .show(ctx, |ui| {
                if t.export {
                    ui.label(crate::i18n::t("Saves your apps, rules and settings to a file, for example to move them to another PC."));
                    ui.add_space(6.0);
                    crate::theme::radio_value(ui, &mut t.readable, false, RichText::new(crate::i18n::t("Protect with a password (recommended)")).strong());
                    crate::theme::radio_value(ui, &mut t.readable, true, "Readable file (not encrypted)");
                    if t.readable {
                        ui.colored_label(
                            p.warn,
                            "Anyone who opens this file can see your apps, their folders and your rules.",
                        );
                    }
                } else {
                    ui.label(crate::i18n::t("This profile is protected. Enter the password it was exported with."));
                }
                if !t.readable || !t.export {
                    ui.add_space(6.0);
                    egui::Grid::new("pw_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                        ui.label(crate::i18n::t("Password"));
                        let r = ui.add(egui::TextEdit::singleline(&mut t.password).password(!t.show).desired_width(260.0));
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !t.export {
                            go = true;
                        }
                        ui.end_row();
                        if t.export {
                            ui.label(crate::i18n::t("Confirm"));
                            ui.add(egui::TextEdit::singleline(&mut t.confirm).password(!t.show).desired_width(260.0));
                            ui.end_row();
                        }
                        ui.label("");
                        crate::theme::check(ui, &mut t.show, crate::i18n::t("Show password"));
                        ui.end_row();
                    });
                    if t.export {
                        ui.label(
                            RichText::new(crate::i18n::t("At least 8 characters. Citadel can't recover a forgotten password."))
                                .small()
                                .color(p.muted),
                        );
                    }
                }
                if let Some(e) = &t.error {
                    ui.colored_label(p.bad, e);
                }
                ui.add_space(8.0);
                let label = if t.export { "Export…" } else { "Import" };
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, label, p.accent).clicked() {
                        go = true;
                    }
                    if ui.add(egui::Button::new(crate::i18n::t("Cancel")).min_size(Vec2::new(90.0, 32.0))).clicked() {
                        cancel = true;
                    }
                });
            });
        if !open || cancel {
            self.transfer = None;
            return;
        }
        if !go {
            return;
        }
        let t = self.transfer.as_mut().unwrap();
        if !t.export {
            match sys::open_with_password(&t.data, &t.password) {
                Some(json) => {
                    self.transfer = None;
                    self.finish_import(&json);
                }
                None => t.error = Some("Wrong password, or the file was changed or damaged.".into()),
            }
            return;
        }
        if !t.readable {
            if t.password.chars().count() < 8 {
                t.error = Some("Use a password of at least 8 characters.".into());
                return;
            }
            if t.password != t.confirm {
                t.error = Some("The two passwords don't match.".into());
                return;
            }
        }
        let (filter, ext) = if t.readable {
            ("Readable profile (*.json)|*.json", "json")
        } else {
            ("Protected Citadel profile (*.citadel)|*.citadel", "citadel")
        };
        let Some(path) = sys::file_dialog(true, "Export profile", filter, ext) else { return };
        let text = self.profile.to_readable();
        let bytes = if t.readable {
            Some(text.into_bytes())
        } else {
            sys::seal_with_password(text.as_bytes(), &t.password)
        };
        let readable = t.readable;
        match bytes.map(|b| std::fs::write(&path, b)) {
            Some(Ok(())) => {
                self.transfer = None;
                self.say(
                    if readable { "Profile exported (readable)." } else { "Profile exported, protected by your password." },
                    false,
                );
            }
            Some(Err(e)) => t.error = Some(format!("Couldn't save: {e}")),
            None => t.error = Some("Windows couldn't encrypt the file.".into()),
        }
    }

    pub(crate) fn about_window(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.about_open {
            return;
        }
        let mut open = true;
        let section = |ui: &mut egui::Ui, title: &str| {
            ui.add_space(10.0);
            ui.label(RichText::new(title).font(semibold(14.5)).color(p.accent));
            ui.add_space(2.0);
        };
        let features: [(&str, &str); 20] = [
            ("Allow-list protection", "Only the apps you approve can reach the internet; everything else is stopped quietly."),
            ("Quick modes", "Normal, Block everything, Allow all outgoing, and a 30-minute Learning mode."),
            ("Tray icon", "Citadel keeps running in the notification area; switch modes from there."),
            ("Blocked-connection alerts", "See which app tried to connect and allow it, block it, or decide later."),
            ("Timers", "Allow an app for 5 minutes up to 24 hours; it's blocked again when time runs out."),
            ("Survives app updates", "One \"any version\" entry keeps matching new versions, Store apps included."),
            ("Local network only", "Let an app reach your printer or NAS but never the internet."),
            ("Rules editor", "Allow or block addresses, ports, protocols and website names, for one app or all."),
            ("Blocklists", "Stop Windows telemetry, Windows Update or Microsoft app servers with one switch."),
            ("Threat lists", "One-click lists of bad IP addresses and scam, phishing and malware websites, updated daily."),
            ("Check access", "Right-click any app to see why it can or can't connect, and fix out-of-date filters."),
            ("System rules", "DNS, DHCP and other essentials keep working out of the box."),
            ("Windows services & Store apps", "Control services and Microsoft Store (UWP) apps, not just programs."),
            ("Connections & open ports", "See what is talking to the network right now and act on it."),
            ("Traffic", "Live download/upload graph, traffic per app, and upload speed limits."),
            ("Packets log", "Every blocked connection with its app icon, address and filter; Windows' own traffic labelled."),
            ("Protection", "Password lock, tamper, start-up, port-scan and hosts-file protection."),
            ("Private", "Encrypted profile, password-protected exports, no telemetry."),
            ("IPv4 and IPv6", "Filters cover both kinds of internet address."),
            ("Comfortable to use", "Light or dark theme, adjustable text size, \"Allow an open app\" picker."),
        ];
        egui::Window::new(RichText::new(crate::i18n::t("About Citadel")).font(semibold(15.0)))
            .id(egui::Id::new("about_citadel"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(Vec2::new(620.0, 560.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::draw_shield(ui, 64.0, p.accent);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Citadel").font(semibold(26.0)));
                        ui.label(RichText::new(crate::i18n::t("Your network, your rules.")).color(p.text));
                        ui.label(
                            RichText::new(format!("Version {}  ·  Windows 10 and 11  ·  64-bit", env!("CARGO_PKG_VERSION")))
                                .small()
                                .color(p.muted),
                        );
                    });
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let repo = format!("https://github.com/{}", crate::update::REPO);
                    for (label, url) in [
                        ("Project on GitHub", repo.clone()),
                        ("User guide", format!("{repo}/blob/main/docs/USER_GUIDE.md")),
                        ("What's new", format!("{repo}/blob/main/CHANGELOG.md")),
                        ("All releases", format!("{repo}/releases")),
                        ("Report a problem", format!("{repo}/issues")),
                    ] {
                        if ui.link(RichText::new(label).color(p.accent)).clicked() {
                            sys::open_file(&url);
                        }
                    }
                    if ui.link(RichText::new(crate::i18n::t("Check for updates")).color(p.accent)).clicked() {
                        self.fx.update_now = true;
                        self.fx.update_manual = true;
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let repo = format!("https://github.com/{}", crate::update::REPO);
                    ui.label(RichText::new(crate::i18n::t("More information:")).small().color(p.muted));
                    for (label, path) in [
                        ("Features", "blob/main/docs/FEATURES.md"),
                        ("How it works", "blob/main/docs/MECHANICS.md"),
                        ("Architecture", "blob/main/docs/ARCHITECTURE.md"),
                        ("Security", "blob/main/SECURITY.md"),
                        ("Comparison", "blob/main/docs/COMPARISON.md"),
                        ("Licence (GPL-3.0)", "blob/main/LICENSE"),
                        ("Third-party notices", "blob/main/THIRD_PARTY_NOTICES.md"),
                        ("Source code", "tree/main/src"),
                    ] {
                        if ui.link(RichText::new(label).color(p.accent)).clicked() {
                            sys::open_file(&format!("{repo}/{path}"));
                        }
                    }
                });
                egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| {
                    section(ui, "What it does");
                    ui.label(
                        "Citadel decides which apps on this computer may use the network. It works directly with the \
                         Windows Filtering Platform (WFP), the filtering engine built into Windows, so the protection \
                         is enforced by Windows itself and, with permanent rules (the default), keeps working after Citadel is closed.",
                    );
                    ui.add_space(4.0);
                    ui.label(
                        "It is a single program file, needs nothing else installed, and goes online only to download the \
                         threat lists you choose and to check for a new version (you can turn that off in Settings). Changing filters needs administrator rights; browsing your apps, rules \
                         and connections does not.",
                    );

                    section(ui, "Good to know");
                    egui::Frame::new()
                        .fill(p.accent.gamma_multiply(0.10))
                        .stroke(egui::Stroke::new(1.0, p.accent.gamma_multiply(0.35)))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                "Citadel is not a settings screen for Windows Firewall and never changes it. It adds \
                                 its own filters to the Windows Filtering Platform, the same technology Windows \
                                 Firewall is built on, so both can run side by side. Turning Citadel's filters off \
                                 (Disable filters) removes everything Citadel added.",
                            );
                        });

                    section(ui, "Features");
                    egui::Grid::new("about_features").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                        for (name, text) in features {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("✔").color(p.ok));
                                ui.label(RichText::new(name).font(semibold(13.0)));
                            });
                            ui.label(RichText::new(text).color(p.muted));
                            ui.end_row();
                        }
                    });

                    section(ui, "Command line");
                    ui.monospace("citadel.exe -install          turn filters on");
                    ui.monospace("citadel.exe -install -temp    turn filters on until the next restart");
                    ui.monospace("citadel.exe -uninstall        undo everything Citadel changed (filters, hosts section, start-up task, limits)");
                    ui.monospace("citadel.exe -uninstall -purge also delete Citadel's settings, lists and logs");

                    section(ui, "Your data");
                    ui.label(
                        RichText::new(format!("Settings, log and threat lists are kept in {}", model::data_dir().display()))
                            .color(p.muted),
                    );
                    ui.label(
                        RichText::new(
                            "Website threat lists are written to one marked section of Windows' hosts file; removing the \
                             lists removes it again.",
                        )
                        .color(p.muted),
                    );
                    ui.label(
                        RichText::new(
                            "Your profile (apps, rules, settings) is saved encrypted with Windows data protection, \
                             so only your Windows account on this PC can read it. You can turn this off in Settings.",
                        )
                        .color(p.muted),
                    );
                    ui.label(
                        RichText::new(crate::i18n::t("Portable mode: put an empty file named citadel.ini next to citadel.exe to keep everything beside it."))
                            .small()
                            .color(p.muted),
                    );
                    ui.add_space(6.0);
                });
            });
        self.about_open = open;
    }

    /// The round "i" in the header: a switch for the hover hints on the sidebar tabs. Pressed in
    /// (filled) = the hints show; out (outline only) = they stay off.
    pub(crate) fn guide_button(&mut self, ui: &mut egui::Ui, p: &Pal) {
        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), egui::Sense::click());
        let on = self.profile.settings.tab_hints;
        let c = rect.center();
        if on {
            ui.painter().circle_filled(c, 11.0, p.accent);
            ui.painter().text(c, egui::Align2::CENTER_CENTER, "i", semibold(14.0), theme::on_color(p.accent));
        } else {
            let color = if resp.hovered() { p.text } else { p.muted };
            ui.painter().circle_stroke(c, 11.0, Stroke::new(1.3, color));
            ui.painter().text(c, egui::Align2::CENTER_CENTER, "i", semibold(14.0), color);
        }
        self.guide_btn = rect;
        let tip = if on { "Tab hints are on. Click to turn them off." } else { "Tab hints are off. Click to turn them on." };
        let resp = resp.on_hover_text(crate::i18n::t(tip));
        if resp.clicked() {
            self.profile.settings.tab_hints = !on;
            self.guide_open = false;
            self.changed(false);
        }
    }

    /// The quick guide (Help menu): a balloon under the header's "i" button with a line for every
    /// tab, grouped like the sidebar. A click outside it, or Esc, closes it.
    pub(crate) fn guide_balloon(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.guide_open {
            return;
        }
        let screen = ctx.content_rect();
        let width = (screen.width() - 60.0).clamp(240.0, 470.0);
        let x = self.guide_btn.left().min(screen.right() - width - 44.0).max(screen.left() + 8.0);
        // Without the button (a narrow window hides it) the balloon opens near the top left.
        let pos = if self.guide_btn.width() < 1.0 {
            egui::pos2(screen.left() + 220.0, screen.top() + 64.0)
        } else {
            egui::pos2(x, self.guide_btn.bottom() + 8.0)
        };
        let max_h = (screen.bottom() - pos.y - 40.0).max(160.0);
        let area = egui::Area::new(egui::Id::new("quick_guide")).fixed_pos(pos).show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.accent.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(16, 12))
                .shadow(egui::Shadow { offset: [0, 6], blur: 20, spread: 0, color: Color32::from_black_alpha(60) })
                .show(ui, |ui| {
                    ui.set_width(width);
                    ui.label(RichText::new(crate::i18n::t("Quick guide to the tabs")).font(semibold(15.0)).color(p.text));
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(max_h).auto_shrink([false, true]).show(ui, |ui| {
                        for (n, &(tab, label)) in TABS.iter().enumerate() {
                            if n == 0 || n == 5 {
                                ui.add_space(if n == 0 { 4.0 } else { 12.0 });
                                let head = if n == 0 { "APPS AND RULES" } else { "NETWORK" };
                                ui.label(RichText::new(crate::i18n::t(head)).font(semibold(10.5)).color(p.muted));
                                ui.add_space(2.0);
                            }
                            ui.add_space(4.0);
                            ui.label(RichText::new(crate::i18n::t(label)).font(semibold(13.5)).color(p.accent));
                            ui.add(egui::Label::new(RichText::new(tab_brief(tab)).color(p.text)).wrap());
                        }
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            let url = format!("https://github.com/{}/blob/main/docs/USER_GUIDE.md", crate::update::REPO);
                            if ui.link(RichText::new(crate::i18n::t("Open the full user guide")).color(p.accent)).clicked() {
                                sys::open_file(&url);
                            }
                        });
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(crate::i18n::t("The round i in the header turns the hover hints on or off."))
                                .small()
                                .color(p.muted),
                        );
                    });
                });
        });
        let rect = area.response.rect;
        let (esc, pressed, at) =
            ctx.input(|i| (i.key_pressed(egui::Key::Escape), i.pointer.any_pressed(), i.pointer.interact_pos()));
        let outside = pressed && at.is_some_and(|a| !rect.contains(a) && !self.guide_btn.contains(a));
        if esc || outside {
            self.guide_open = false;
        }
    }

    pub(crate) fn confirm_dialog(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(c) = self.confirm.clone() else { return };
        let (title, text, yes) = match &c {
            Confirm::Enable if self.first_learning_due() => (
                "Enable filters",
                "This is the first time Citadel is switched on after install. For the first 5 minutes it learns: \
                 every app that connects (your VPN, browser and so on) is allowed and remembered, so open and \
                 connect the apps you use now. After that Citadel returns to normal mode, where apps that \
                 aren't allowed are blocked. Continue?"
                    .to_string(),
                "Enable and learn for 5 minutes",
            ),
            Confirm::Enable => (
                "Enable filters",
                "This will deny network access to apps as defined by the current configuration. Continue?".to_string(),
                "Enable filters",
            ),
            Confirm::Disable => (
                "Disable filters",
                "This will restore network access for all apps that are currently blocked. Continue?".to_string(),
                "Disable filters",
            ),
            Confirm::Exit => (
                "Exit",
                if self.filters_on {
                    "Installed filters will continue to work even if you exit. Continue?".to_string()
                } else {
                    "Timers only work while Citadel is running. Exit?".to_string()
                },
                "Exit",
            ),
            Confirm::DeleteApps(v) => ("Are you sure?", format!("Delete selected item(s)? ({})", v.len()), "Delete"),
            Confirm::DeleteRules(v) => ("Are you sure?", format!("Delete selected rule(s)? ({})", v.len()), "Delete"),
            Confirm::ClearLog => ("Clear log", "Clear the packets log?".to_string(), "Clear"),
            Confirm::PurgeUnused => (
                "Purge unused apps",
                "Remove apps that are blocked, have no rules and whose file no longer exists?".to_string(),
                "Purge",
            ),
            Confirm::PurgeTimers => ("Purge timers", "Delete all timers?".to_string(), "Delete"),
            Confirm::NeedAdmin => (
                "Administrator rights needed",
                "Changing filters needs administrator rights. Restart Citadel as administrator?".to_string(),
                "Restart as administrator",
            ),
            Confirm::AllowApp(_) => (
                "Allow app",
                "Are you sure you want to enable full internet access for this application?".to_string(),
                "Allow",
            ),
        };
        let color = match c {
            Confirm::Enable | Confirm::AllowApp(_) => p.ok,
            Confirm::Disable | Confirm::DeleteApps(_) | Confirm::DeleteRules(_) => p.bad,
            _ => p.accent,
        };
        let mut result: Option<bool> = None;
        let modal = egui::Modal::new(egui::Id::new("confirm")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.label(RichText::new(title).font(semibold(16.0)));
            ui.add_space(6.0);
            ui.label(text);
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if theme::primary_button(ui, yes, color).clicked() {
                    result = Some(true);
                }
                if ui.add(egui::Button::new(crate::i18n::t("Cancel")).min_size(Vec2::new(90.0, 32.0))).clicked() {
                    result = Some(false);
                }
            });
        });
        if modal.should_close() && result.is_none() {
            result = Some(false);
        }
        let Some(yes) = result else { return };
        self.confirm = None;
        if !yes {
            return;
        }
        match c {
            Confirm::Enable => self.enable_with_first_learning(),
            Confirm::Disable => self.remove_filters(),
            Confirm::Exit => {
                let _ = self.profile.save();
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Confirm::DeleteApps(v) => {
                let limited: Vec<String> = self
                    .profile
                    .apps
                    .iter()
                    .filter(|a| a.upload_kbps > 0 && !a.undeletable && v.iter().any(|x| x.eq_ignore_ascii_case(&a.path)))
                    .map(|a| a.path.clone())
                    .collect();
                crate::extras::remove_limits(limited);
                self.profile
                    .apps
                    .retain(|a| a.undeletable || !v.iter().any(|x| x.eq_ignore_ascii_case(&a.path)));
                self.selected.clear();
                self.changed(true);
            }
            Confirm::DeleteRules(v) => {
                self.profile.user_rules.retain(|r| !v.contains(&r.name));
                self.selected.clear();
                self.changed(true);
            }
            Confirm::ClearLog => {
                self.log.clear();
                let _ = std::fs::write(model::log_path(), b"");
            }
            Confirm::PurgeUnused => {
                let before = self.profile.apps.len();
                let limited: Vec<String> =
                    self.profile.apps.iter().filter(|a| a.upload_kbps > 0).map(|a| a.path.clone()).collect();
                let used: Vec<String> = self
                    .profile
                    .system_rules()
                    .iter()
                    .chain(self.profile.user_rules.iter())
                    .flat_map(|r| r.apps.iter().map(|a| a.to_lowercase()))
                    .collect();
                self.profile.apps.retain(|a| {
                    a.undeletable
                        || a.enabled
                        || used.contains(&a.path.to_lowercase())
                        || a.kind() != AppKind::File
                        || std::path::Path::new(&a.path).exists()
                });
                let gone: Vec<String> = limited
                    .into_iter()
                    .filter(|p| !self.profile.apps.iter().any(|a| a.path.eq_ignore_ascii_case(p)))
                    .collect();
                crate::extras::remove_limits(gone);
                let n = before - self.profile.apps.len();
                self.say(format!("Removed {n} unused app(s)."), false);
                self.changed(false);
            }
            Confirm::PurgeTimers => {
                for a in self.profile.apps.iter_mut() {
                    a.timer_end = None;
                }
                self.changed(true);
            }
            Confirm::NeedAdmin => {
                if self.shot.is_none() && sys::relaunch_as_admin() {
                    let _ = self.profile.save();
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            Confirm::AllowApp(path) => self.set_app(&path, true),
        }
    }

    pub(crate) fn toast_view(&mut self, ctx: &egui::Context, p: &Pal) {
        let Some(until) = self.toast.until else { return };
        if Instant::now() > until {
            self.toast.until = None;
            return;
        }
        let color = if self.toast.error { p.bad } else { p.accent };
        egui::Area::new(egui::Id::new("toast"))
            .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -44.0))
            .interactable(false)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .shadow(egui::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(40) })
                    .show(ui, |ui| {
                        ui.set_max_width(640.0);
                        ui.label(RichText::new(&self.toast.text).color(color));
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}
