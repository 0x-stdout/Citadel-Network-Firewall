// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Citadel's look: colours, fonts, the shield logo and a few styled widgets.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Pos2, Rect, RichText, Stroke, Ui, Vec2};

#[derive(Clone, Copy)]
pub struct Pal {
    pub bg: Color32,
    /// Header, side list, status bar and detail panel (a shade darker than cards).
    pub chrome: Color32,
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
            bg: Color32::from_rgb(0x0b, 0x12, 0x20),
            chrome: Color32::from_rgb(0x0e, 0x16, 0x28),
            surface: Color32::from_rgb(0x11, 0x1a, 0x2c),
            surface2: Color32::from_rgb(0x17, 0x23, 0x3a),
            border: Color32::from_rgb(0x1f, 0x2b, 0x42),
            text: Color32::from_rgb(0xe6, 0xed, 0xf7),
            muted: Color32::from_rgb(0x9a, 0xa8, 0xbe),
            accent: Color32::from_rgb(0x38, 0xbd, 0xf8),
            ok: Color32::from_rgb(0x34, 0xd3, 0x99),
            bad: Color32::from_rgb(0xf8, 0x71, 0x71),
            warn: Color32::from_rgb(0xfb, 0xbf, 0x24),
        }
    } else {
        Pal {
            bg: Color32::from_rgb(0xf3, 0xf5, 0xf8),
            chrome: Color32::WHITE,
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

/// Inter (SIL Open Font License) is built in; Windows' Segoe UI stays as the fallback for
/// anything Inter doesn't have.
const INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.otf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.otf");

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
    let mut semi_family = vec!["inter-sb".to_string()];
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
    defs.font_data
        .insert("inter".into(), std::sync::Arc::new(egui::FontData::from_static(INTER_REGULAR)));
    defs.font_data
        .insert("inter-sb".into(), std::sync::Arc::new(egui::FontData::from_static(INTER_SEMIBOLD)));
    defs.families.entry(FontFamily::Proportional).or_default().insert(0, "inter".into());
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
    v.selection.bg_fill = p.accent.gamma_multiply(0.22);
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
        s.spacing.button_padding = Vec2::new(12.0, 5.0);
        s.spacing.interact_size.y = 30.0;
        // Text in lists must not swallow clicks: right-click opens the row's menu anywhere.
        s.interaction.selectable_labels = false;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Button, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.0));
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
        egui::Button::new(RichText::new(text).font(semibold(13.5)).color(on_color(color)))
            .fill(color)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(140.0, 32.0)),
    )
}

/// Dark text on light colours, white text on dark ones.
pub fn on_color(c: Color32) -> Color32 {
    let l = 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
    if l > 140.0 {
        Color32::from_rgb(0x06, 0x20, 0x2e)
    } else {
        Color32::WHITE
    }
}

/// `a` mixed with `b`: t = 0 is a, t = 1 is b.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// A tick box: a rounded square, filled with the accent colour when on.
pub fn tick(ui: &mut Ui, p: &Pal, on: &mut bool) -> egui::Response {
    tick_with(ui, p.accent, p.muted, on)
}

fn paint_tick(ui: &Ui, rect: Rect, accent: Color32, edge_color: Color32, on: bool, hovered: bool) {
    let r = CornerRadius::same(5);
    if on {
        ui.painter().rect_filled(rect, r, accent);
        let c = rect.center();
        let ink = Stroke::new(2.0, on_color(accent));
        ui.painter().line_segment([Pos2::new(c.x - 4.5, c.y + 0.5), Pos2::new(c.x - 1.5, c.y + 3.5)], ink);
        ui.painter().line_segment([Pos2::new(c.x - 1.5, c.y + 3.5), Pos2::new(c.x + 4.5, c.y - 3.5)], ink);
    } else {
        let edge = if hovered { accent } else { edge_color };
        ui.painter().rect_stroke(rect.shrink(0.75), r, Stroke::new(1.5, edge), egui::StrokeKind::Inside);
    }
}

fn tick_with(ui: &mut Ui, accent: Color32, edge_color: Color32, on: &mut bool) -> egui::Response {
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::splat(18.0), egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    paint_tick(ui, rect, accent, edge_color, *on, resp.hovered());
    resp
}

fn paint_radio(ui: &Ui, rect: Rect, accent: Color32, edge_color: Color32, on: bool, hovered: bool) {
    let c = rect.center();
    let r = rect.width() / 2.0;
    if on {
        ui.painter().circle_filled(c, r, accent);
        ui.painter().circle_filled(c, r * 0.38, on_color(accent));
    } else {
        let edge = if hovered { accent } else { edge_color };
        ui.painter().circle_stroke(c, r - 0.75, Stroke::new(1.5, edge));
    }
}

/// A small icon plus a text label as one widget, so it lays out the same in left-to-right and
/// right-to-left rows. `paint` draws the icon: (ui, icon rect, accent, edge colour, hovered).
fn labelled(
    ui: &mut Ui,
    label: impl Into<egui::WidgetText>,
    paint: impl FnOnce(&Ui, Rect, Color32, Color32, bool),
) -> egui::Response {
    const ICON: f32 = 18.0;
    const GAP: f32 = 8.0;
    let accent = ui.visuals().selection.stroke.color;
    let edge = mix(ui.visuals().text_color(), ui.visuals().window_fill, 0.45);
    let wrap_w = (ui.available_width() - ICON - GAP).max(60.0);
    // Long labels wrap on a page; in a row of buttons they stay on one line.
    let vertical = ui.layout().is_vertical();
    let mode = if vertical { egui::TextWrapMode::Wrap } else { egui::TextWrapMode::Extend };
    let galley = label.into().into_galley(ui, Some(mode), wrap_w, egui::TextStyle::Body);
    let min_h = if vertical { ICON + 6.0 } else { ui.spacing().interact_size.y };
    let h = galley.size().y.max(min_h);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ICON + GAP + galley.size().x, h), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let top = if galley.size().y > ICON { rect.top() + 2.0 } else { rect.center().y - ICON / 2.0 };
        let box_rect = Rect::from_min_size(Pos2::new(rect.left(), top), Vec2::splat(ICON));
        paint(ui, box_rect, accent, edge, resp.hovered());
        let at = Pos2::new(rect.left() + ICON + GAP, rect.center().y - galley.size().y / 2.0);
        ui.painter().galley(at, galley, ui.visuals().text_color());
    }
    resp
}

/// A labelled check box in the same style (a drop-in for `ui.checkbox`).
pub fn check(ui: &mut Ui, on: &mut bool, label: impl Into<egui::WidgetText>) -> egui::Response {
    let state = *on;
    let mut resp = labelled(ui, label, |ui, rect, accent, edge, hov| paint_tick(ui, rect, accent, edge, state, hov));
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    resp
}

/// A labelled radio button in the same style (a drop-in for `ui.radio`).
pub fn radio(ui: &mut Ui, selected: bool, label: impl Into<egui::WidgetText>) -> egui::Response {
    labelled(ui, label, |ui, rect, accent, edge, hov| paint_radio(ui, rect, accent, edge, selected, hov))
}

/// A drop-in for `ui.radio_value`.
pub fn radio_value<T: PartialEq>(ui: &mut Ui, current: &mut T, value: T, label: impl Into<egui::WidgetText>) -> egui::Response {
    let mut resp = radio(ui, *current == value, label);
    if resp.clicked() && *current != value {
        *current = value;
        resp.mark_changed();
    }
    resp
}

/// A small arrow (up or down) drawn with shapes, so both directions are the same size and
/// shape whatever fonts are installed. It reserves its own space, so it never covers text.
pub fn draw_arrow(ui: &mut Ui, up: bool, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 16.0), egui::Sense::hover());
    let c = rect.center();
    let d = if up { -1.0_f32 } else { 1.0_f32 };
    let tip = Pos2::new(c.x, c.y + d * 7.0);
    let tail = Pos2::new(c.x, c.y - d * 7.0);
    let neck = c.y - d * 0.5;
    let painter = ui.painter();
    painter.line_segment([tail, Pos2::new(c.x, neck)], Stroke::new(2.4, color));
    painter.add(egui::Shape::convex_polygon(
        vec![tip, Pos2::new(c.x - 6.0, neck), Pos2::new(c.x + 6.0, neck)],
        color,
        Stroke::NONE,
    ));
}

/// The header shield: a navy shield with a padlock, drawn with lines so it stays sharp at any size.
pub fn draw_shield(ui: &mut Ui, h: f32, accent: Color32) -> egui::Response {
    let s = h / 34.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(30.0 * s, h), egui::Sense::hover());
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    let cubic = |a: (f32, f32), b: (f32, f32), c: (f32, f32), d: (f32, f32), t: f32| {
        let u = 1.0 - t;
        (
            u * u * u * a.0 + 3.0 * u * u * t * b.0 + 3.0 * u * t * t * c.0 + t * t * t * d.0,
            u * u * u * a.1 + 3.0 * u * u * t * b.1 + 3.0 * u * t * t * c.1 + t * t * t * d.1,
        )
    };
    let mut pts = vec![at(15.0, 1.0), at(28.0, 6.0), at(28.0, 17.0)];
    for i in 1..=10 {
        let (x, y) = cubic((28.0, 17.0), (28.0, 25.0), (22.0, 30.5), (15.0, 33.0), i as f32 / 10.0);
        pts.push(at(x, y));
    }
    for i in 1..=10 {
        let (x, y) = cubic((15.0, 33.0), (8.0, 30.5), (2.0, 25.0), (2.0, 17.0), i as f32 / 10.0);
        pts.push(at(x, y));
    }
    pts.push(at(2.0, 6.0));
    ui.painter().add(egui::Shape::convex_polygon(
        pts,
        Color32::from_rgb(0x1e, 0x3a, 0x5f),
        Stroke::new(2.0 * s, accent),
    ));
    let body = Rect::from_min_max(at(10.0, 13.0), at(20.0, 22.0));
    ui.painter().rect_filled(body, CornerRadius::same((2.0 * s).round() as u8), accent);
    let mut shackle = vec![at(12.0, 13.0)];
    for i in 0..=12 {
        let a = std::f32::consts::PI * (1.0 - i as f32 / 12.0);
        shackle.push(at(15.0 + 3.0 * a.cos(), 11.0 - 3.0 * a.sin()));
    }
    shackle.push(at(18.0, 13.0));
    ui.painter().add(egui::Shape::line(shackle, Stroke::new(2.0 * s, accent)));
    resp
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
