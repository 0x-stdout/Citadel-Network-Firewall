// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's look: colours, fonts, the shield logo and a few styled widgets.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Pos2, Rect, RichText, Stroke, Ui, Vec2};

#[derive(Clone, Copy)]
pub struct Pal {
    pub bg: Color32,
    pub surface: Color32,
    pub surface2: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub ok: Color32,
    pub bad: Color32,
    pub warn: Color32,
}

pub fn pal(dark: bool) -> Pal {
    if dark {
        Pal {
            // Citadel navy (#050b1a / #14213d in the brand pack).
            bg: Color32::from_rgb(0x08, 0x10, 0x20),
            surface: Color32::from_rgb(0x0f, 0x19, 0x2e),
            surface2: Color32::from_rgb(0x15, 0x22, 0x3c),
            border: Color32::from_rgb(0x22, 0x33, 0x52),
            text: Color32::from_rgb(0xe6, 0xed, 0xf5),
            muted: Color32::from_rgb(0x8b, 0x98, 0xa9),
            accent: Color32::from_rgb(0x2f, 0xa8, 0xe0), // brand mid blue
            ok: Color32::from_rgb(0x22, 0xc5, 0x5e),
            bad: Color32::from_rgb(0xf0, 0x52, 0x52),
            warn: Color32::from_rgb(0xf5, 0x9e, 0x0b),
        }
    } else {
        Pal {
            bg: Color32::from_rgb(0xf3, 0xf5, 0xf8),
            surface: Color32::WHITE,
            surface2: Color32::from_rgb(0xf7, 0xf9, 0xfc),
            border: Color32::from_rgb(0xe1, 0xe6, 0xee),
            text: Color32::from_rgb(0x0f, 0x17, 0x2a),
            muted: Color32::from_rgb(0x64, 0x74, 0x8b),
            accent: Color32::from_rgb(0x1a, 0x5f, 0xb4), // brand deep blue
            ok: Color32::from_rgb(0x16, 0xa3, 0x4a),
            bad: Color32::from_rgb(0xdc, 0x26, 0x26),
            warn: Color32::from_rgb(0xd9, 0x77, 0x06),
        }
    }
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut defs = egui::FontDefinitions::default();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    let regular = std::fs::read(format!("{windir}\\Fonts\\segoeui.ttf")).ok();
    let semi = std::fs::read(format!("{windir}\\Fonts\\seguisb.ttf"))
        .ok()
        .or_else(|| std::fs::read(format!("{windir}\\Fonts\\segoeuib.ttf")).ok());
    let fallback = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if let Some(r) = regular {
        defs.font_data
            .insert("segoe".into(), std::sync::Arc::new(egui::FontData::from_owned(r)));
        defs.families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".into());
    }
    let mut semi_family = vec![];
    if let Some(s) = semi {
        defs.font_data
            .insert("segoe-sb".into(), std::sync::Arc::new(egui::FontData::from_owned(s)));
        semi_family.push("segoe-sb".to_string());
    } else if defs.font_data.contains_key("segoe") {
        semi_family.push("segoe".to_string());
    }
    semi_family.extend(fallback);
    // Symbols such as 🔒 ➕ 🗑 ⟳ come from Windows' own symbol and emoji fonts (read at run time,
    // so they don't make the program bigger).
    for (key, file) in [("segoe-symbol", "seguisym.ttf"), ("segoe-emoji", "seguiemj.ttf")] {
        if let Ok(bytes) = std::fs::read(format!("{windir}\\Fonts\\{file}")) {
            defs.font_data
                .insert(key.into(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
            for fam in [FontFamily::Proportional, FontFamily::Monospace] {
                defs.families.entry(fam).or_default().push(key.into());
            }
            semi_family.push(key.into());
        }
    }
    defs.families.insert(FontFamily::Name("semibold".into()), semi_family);
    ctx.set_fonts(defs);
}

fn visuals(dark: bool) -> egui::Visuals {
    let p = pal(dark);
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.surface;
    v.faint_bg_color = p.surface2;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.selection.bg_fill = p.accent.gamma_multiply(if dark { 0.45 } else { 0.22 });
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent;
    v.override_text_color = Some(p.text);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = CornerRadius::same(6);
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.weak_bg_fill = p.surface2;
    v.widgets.inactive.bg_fill = p.surface2;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.hovered.weak_bg_fill = p.accent.gamma_multiply(0.12);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent.gamma_multiply(0.6));
    v.widgets.active.weak_bg_fill = p.accent.gamma_multiply(0.22);
    v
}

pub fn apply_style(ctx: &egui::Context) {
    ctx.set_visuals_of(egui::Theme::Light, visuals(false));
    ctx.set_visuals_of(egui::Theme::Dark, visuals(true));
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 4.0);
        s.spacing.interact_size.y = 26.0;
        // Text in lists must not swallow clicks: right-click opens the row's menu anywhere.
        s.interaction.selectable_labels = false;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(13.5));
        s.text_styles.insert(egui::TextStyle::Button, FontId::proportional(13.5));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(11.5));
        s.text_styles.insert(egui::TextStyle::Heading, semibold(18.0));
    });
}

/// The Citadel shield: a rounded shield with a battlement notch line and a check.
const LOGO_PNG: &[u8] = include_bytes!("../assets/citadel-mark-256.png");
const ICON_PNG: &[u8] = include_bytes!("../assets/citadel-icon-256.png");

/// The Citadel shield (from the person's icon pack), loaded once.
pub fn logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let id = egui::Id::new("citadel_logo_texture");
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(t);
    }
    let img = image::load_from_memory(LOGO_PNG).ok()?.to_rgba8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let tex = ctx.load_texture(
        "citadel_logo",
        egui::ColorImage::from_rgba_unmultiplied([w, h], img.as_raw()),
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    Some(tex)
}

pub fn draw_logo(ui: &mut Ui, size: f32, accent: Color32) -> egui::Response {
    match logo_texture(ui.ctx()) {
        Some(t) => ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(t.id(), Vec2::splat(size)))),
        None => {
            let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
            paint_logo(ui.painter(), rect, accent);
            resp
        }
    }
}

pub fn shield_points(rect: Rect) -> Vec<Pos2> {
    let w = rect.width();
    let h = rect.height();
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * w, rect.top() + y * h);
    let mut pts = vec![at(0.5, 0.04), at(0.9, 0.17), at(0.9, 0.48)];
    // Curved lower sides down to the tip.
    for i in 1..=8 {
        let t = i as f32 / 8.0;
        pts.push(at(0.9 - 0.4 * t * t, 0.48 + 0.48 * t));
    }
    for i in (0..8).rev() {
        let t = i as f32 / 8.0;
        pts.push(at(0.1 + 0.4 * t * t, 0.48 + 0.48 * t));
    }
    pts.push(at(0.1, 0.17));
    pts
}

pub fn paint_logo(painter: &egui::Painter, rect: Rect, accent: Color32) {
    let pts = shield_points(rect);
    painter.add(egui::Shape::convex_polygon(pts, accent, Stroke::NONE));
    let w = rect.width();
    let h = rect.height();
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * w, rect.top() + y * h);
    let stroke = Stroke::new((w * 0.09).max(1.5), Color32::WHITE);
    painter.line_segment([at(0.31, 0.5), at(0.45, 0.64)], stroke);
    painter.line_segment([at(0.45, 0.64), at(0.70, 0.36)], stroke);
}

/// A 64x64 window icon drawn from the same shield.
pub fn icon() -> egui::IconData {
    if let Ok(img) = image::load_from_memory(ICON_PNG) {
        let img = img.to_rgba8();
        let (width, height) = (img.width(), img.height());
        return egui::IconData { rgba: img.to_vec(), width, height };
    }
    let n = 64usize;
    let rect = Rect::from_min_size(Pos2::ZERO, Vec2::splat(n as f32));
    let poly = shield_points(rect);
    let inside = |x: f32, y: f32| {
        let mut c = false;
        let mut j = poly.len() - 1;
        for i in 0..poly.len() {
            let (a, b) = (poly[i], poly[j]);
            if (a.y > y) != (b.y > y) && x < (b.x - a.x) * (y - a.y) / (b.y - a.y) + a.x {
                c = !c;
            }
            j = i;
        }
        c
    };
    let on_check = |x: f32, y: f32| {
        let seg = |p: (f32, f32), q: (f32, f32)| {
            let (px, py) = (p.0 * n as f32, p.1 * n as f32);
            let (qx, qy) = (q.0 * n as f32, q.1 * n as f32);
            let (dx, dy) = (qx - px, qy - py);
            let t = (((x - px) * dx + (y - py) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            let (cx, cy) = (px + t * dx - x, py + t * dy - y);
            (cx * cx + cy * cy).sqrt()
        };
        seg((0.31, 0.5), (0.45, 0.64)).min(seg((0.45, 0.64), (0.70, 0.36))) < 3.2
    };
    let mut rgba = vec![0u8; n * n * 4];
    for y in 0..n {
        for x in 0..n {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let i = (y * n + x) * 4;
            if inside(fx, fy) {
                let c = if on_check(fx, fy) { [255, 255, 255] } else { [0x25, 0x63, 0xeb] };
                rgba[i..i + 4].copy_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
    }
    egui::IconData { rgba, width: n as u32, height: n as u32 }
}

/// A filled pill with a dot, for states.
pub fn pill(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 4.0, color);
                ui.label(RichText::new(text).font(semibold(12.5)).color(color));
            });
        });
}

/// A small coloured tag (Allow / Block, counts).
pub fn tag(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.14))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).font(semibold(11.5)).color(color));
        });
}

pub fn primary_button(ui: &mut Ui, text: &str, color: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).font(semibold(13.5)).color(Color32::WHITE))
            .fill(color)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(140.0, 32.0)),
    )
}

pub fn card<R>(ui: &mut Ui, p: &Pal, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
        .show(ui, add)
        .inner
}
