// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's icon in the notification area (system tray), with quick modes.

use std::sync::mpsc;

use eframe::egui;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::model::MODE_NAMES;

pub enum TrayAction {
    Show,
    Mode(u8),
    ToggleFilters,
    Exit,
}

pub struct Tray {
    icon: TrayIcon,
    modes: Vec<CheckMenuItem>,
    filters: MenuItem,
    show_id: tray_icon::menu::MenuId,
    exit_id: tray_icon::menu::MenuId,
    rx: mpsc::Receiver<TrayAction>,
}

const ICON_PNG: &[u8] = include_bytes!("../assets/citadel-icon-256.png");

fn icon() -> Option<tray_icon::Icon> {
    let img = image::load_from_memory(ICON_PNG).ok()?;
    let img = image::imageops::resize(&img.to_rgba8(), 32, 32, image::imageops::FilterType::Lanczos3);
    tray_icon::Icon::from_rgba(img.into_raw(), 32, 32).ok()
}

impl Tray {
    /// Creates the tray icon; clicks wake Citadel even when its window is hidden.
    pub fn new(ctx: &egui::Context, filters_on: bool, mode: u8) -> Option<Tray> {
        let menu = Menu::new();
        let show = MenuItem::new("Open Citadel", true, None);
        let filters = MenuItem::new(if filters_on { "Disable filters" } else { "Enable filters" }, true, None);
        let modes: Vec<CheckMenuItem> = MODE_NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| CheckMenuItem::new(*n, true, i as u8 == mode, None))
            .collect();
        let exit = MenuItem::new("Exit", true, None);
        menu.append(&show).ok()?;
        menu.append(&PredefinedMenuItem::separator()).ok()?;
        for m in &modes {
            menu.append(m).ok()?;
        }
        menu.append(&PredefinedMenuItem::separator()).ok()?;
        menu.append(&filters).ok()?;
        menu.append(&PredefinedMenuItem::separator()).ok()?;
        menu.append(&exit).ok()?;

        let (tx, rx) = mpsc::channel();
        let ids: Vec<(tray_icon::menu::MenuId, TrayActionId)> = {
            let mut v = vec![
                (show.id().clone(), TrayActionId::Show),
                (filters.id().clone(), TrayActionId::Filters),
                (exit.id().clone(), TrayActionId::Exit),
            ];
            for (i, m) in modes.iter().enumerate() {
                v.push((m.id().clone(), TrayActionId::Mode(i as u8)));
            }
            v
        };
        let tx_menu = tx.clone();
        let ctx_menu = ctx.clone();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            if let Some((_, a)) = ids.iter().find(|(id, _)| *id == e.id) {
                let _ = tx_menu.send(a.to_action());
                ctx_menu.request_repaint();
            }
        }));
        let ctx_icon = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
            | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } = e
            {
                let _ = tx.send(TrayAction::Show);
                ctx_icon.request_repaint();
            }
        }));

        let mut b = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("Citadel");
        if let Some(i) = icon() {
            b = b.with_icon(i);
        }
        let icon = b.build().ok()?;
        Some(Tray { icon, modes, filters, show_id: show.id().clone(), exit_id: exit.id().clone(), rx })
    }

    pub fn poll(&self) -> Vec<TrayAction> {
        let _ = (&self.show_id, &self.exit_id);
        self.rx.try_iter().collect()
    }

    /// Keeps the menu ticks and tooltip in step with Citadel.
    pub fn update(&self, filters_on: bool, mode: u8) {
        for (i, m) in self.modes.iter().enumerate() {
            m.set_checked(i as u8 == mode);
        }
        self.filters.set_text(if filters_on { "Disable filters" } else { "Enable filters" });
        let state = if filters_on { "filters on" } else { "filters off" };
        let _ = self
            .icon
            .set_tooltip(Some(format!("Citadel — {state}, {}", MODE_NAMES[mode.min(3) as usize])));
    }
}

#[derive(Clone, Copy)]
enum TrayActionId {
    Show,
    Filters,
    Exit,
    Mode(u8),
}

impl TrayActionId {
    fn to_action(self) -> TrayAction {
        match self {
            TrayActionId::Show => TrayAction::Show,
            TrayActionId::Filters => TrayAction::ToggleFilters,
            TrayActionId::Exit => TrayAction::Exit,
            TrayActionId::Mode(m) => TrayAction::Mode(m),
        }
    }
}
