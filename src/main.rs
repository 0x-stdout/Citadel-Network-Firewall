// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
// Citadel: a simple firewall for Windows built on the Windows Filtering Platform.
#![windows_subsystem = "windows"]

mod activity;
mod app;
mod cleanup;
mod dialogs;
mod extras;
mod i18n;
mod features;
mod model;
mod tray;
mod update;
mod plan;
mod about;
mod sig;
mod sys;
mod theme;
mod trial;
mod views;
mod wfp;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let shot_path = args
        .iter()
        .position(|a| a == "--screenshot")
        .and_then(|i| args.get(i + 1).cloned());

    // Command line: -install / -uninstall (needs administrator rights).
    if shot_path.is_none() {
        if args.iter().any(|a| a.eq_ignore_ascii_case("-uninstall")) {
            // Puts back everything Citadel changed; with -purge its settings and logs go too.
            let purge = args.iter().any(|a| a.eq_ignore_ascii_case("-purge"));
            let problems = cleanup::remove_everything(purge);
            std::process::exit(if problems.is_empty() { 0 } else { 1 });
        }
        if args.iter().any(|a| a.eq_ignore_ascii_case("-install")) {
            let mut profile = model::Profile::load();
            if args.iter().any(|a| a.eq_ignore_ascii_case("-temp")) {
                profile.settings.permanent = false;
            }
            if wfp::install(&profile).is_ok() {
                profile.filters_on = true;
                let _ = profile.save();
            }
            return Ok(());
        }
    }

    // Testing aid: CITADEL_SIZE=1000x700 sets the window size for a screenshot.
    let size = std::env::var("CITADEL_SIZE")
        .ok()
        .filter(|_| shot_path.is_some())
        .and_then(|s| {
            let (w, h) = s.split_once('x')?;
            Some([w.trim().parse::<f32>().ok()?, h.trim().parse::<f32>().ok()?])
        })
        .unwrap_or([1400.0, 800.0]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Citadel")
        .with_inner_size(size)
        .with_min_inner_size([1000.0, 560.0])
        .with_icon(Arc::new(theme::icon()));
    if shot_path.is_some() {
        // Checks run in the background: don't take focus, stay behind other windows.
        viewport = viewport
            .with_active(false)
            .with_window_level(egui::WindowLevel::AlwaysOnBottom);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let shot = shot_path.map(|path| app::Screenshot {
        path,
        frames: 0,
        requested: false,
        done: Arc::new(AtomicBool::new(false)),
    });
    eframe::run_native(
        "Citadel",
        options,
        Box::new(move |cc| Ok(Box::new(app::CitadelApp::new(cc, shot)))),
    )
}
