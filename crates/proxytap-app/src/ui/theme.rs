use std::sync::atomic::{AtomicU8, Ordering};

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, Window, WindowAppearance, px, rgb};

// 0 = uninitialized, 1 = light applied, 2 = dark applied
static APPLIED_MODE: AtomicU8 = AtomicU8::new(0);

/// Synchronizes GPUI theme with macOS Light/Dark appearance and applies
/// ShadowsocksX-NG / native macOS colors and comfortable typography.
/// No-ops if the resolved mode is already applied to avoid redundant window refreshes.
pub fn sync_macos_theme(window: Option<&mut Window>, cx: &mut App) {
    let appearance = window
        .as_ref()
        .map(|w| w.appearance())
        .unwrap_or_else(|| cx.window_appearance());
    let is_dark = matches!(
        appearance,
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    );
    let mode_tag = if is_dark { 2 } else { 1 };
    if APPLIED_MODE.load(Ordering::Relaxed) == mode_tag {
        return;
    }

    let target_mode = if is_dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    Theme::change(target_mode, window, cx);
    Theme::update(cx, |theme| {
        // Keep GPUI's standard 16px rem scale so `.text_sm()` is a crisp 14px,
        // `.text_xs()` is 12px, and Medium buttons/inputs match native macOS controls.
        theme.font_size = px(16.);
        theme.mono_font_size = px(13.);
        theme.radius = px(6.);
        theme.radius_lg = px(8.);

        if theme.is_dark() {
            let blue: Hsla = rgb(0x0A84FF).into();
            let blue_hover: Hsla = rgb(0x2E96FF).into();
            let blue_active: Hsla = rgb(0x006CE0).into();
            let white: Hsla = rgb(0xFFFFFF).into();

            theme.colors.background = rgb(0x1E1E22).into();
            theme.colors.foreground = rgb(0xF5F5F7).into();
            theme.colors.sidebar = rgb(0x26262C).into();
            theme.colors.sidebar_foreground = rgb(0xF5F5F7).into();
            theme.colors.border = rgb(0x3C3C46).into();
            theme.colors.input = rgb(0x3C3C46).into();
            theme.colors.popover = rgb(0x2A2A31).into();
            theme.colors.popover_foreground = rgb(0xF5F5F7).into();
            theme.colors.secondary = rgb(0x34343D).into();
            theme.colors.secondary_foreground = rgb(0xF5F5F7).into();
            theme.colors.muted = rgb(0x2C2C34).into();
            theme.colors.muted_foreground = rgb(0xA1A1AE).into();
            theme.colors.accent = rgb(0x3A3A46).into();
            theme.colors.accent_foreground = rgb(0xFFFFFF).into();

            theme.colors.primary = blue;
            theme.colors.primary_hover = blue_hover;
            theme.colors.primary_active = blue_active;
            theme.colors.primary_foreground = white;
            theme.colors.button_primary = blue;
            theme.colors.button_primary_hover = blue_hover;
            theme.colors.button_primary_active = blue_active;
            theme.colors.button_primary_foreground = white;
            theme.colors.ring = blue;

            // Sleek borderless macOS table palette (soft hairlines, subtle zebra rows).
            theme.colors.table = rgb(0x1E1E22).into();
            theme.colors.table_head = rgb(0x25252B).into();
            theme.colors.table_head_foreground = rgb(0xA1A1AE).into();
            theme.colors.table_even = rgb(0x232329).into();
            theme.colors.table_hover = rgb(0x2E2E37).into();
            theme.colors.table_active = rgb(0x173152).into();
            theme.colors.table_active_border = blue;
            theme.colors.table_row_border = rgb(0x2B2B33).into();
        } else {
            let blue: Hsla = rgb(0x007AFF).into();
            let blue_hover: Hsla = rgb(0x0066D6).into();
            let blue_active: Hsla = rgb(0x0055B8).into();
            let white: Hsla = rgb(0xFFFFFF).into();

            theme.colors.background = rgb(0xFFFFFF).into();
            theme.colors.foreground = rgb(0x1D1D1F).into();
            theme.colors.sidebar = rgb(0xF2F2F7).into();
            theme.colors.sidebar_foreground = rgb(0x1D1D1F).into();
            theme.colors.border = rgb(0xD2D2D7).into();
            theme.colors.input = rgb(0xC6C6CC).into();
            theme.colors.popover = rgb(0xFFFFFF).into();
            theme.colors.popover_foreground = rgb(0x1D1D1F).into();
            theme.colors.secondary = rgb(0xE8E8ED).into();
            theme.colors.secondary_foreground = rgb(0x1D1D1F).into();
            theme.colors.muted = rgb(0xF2F2F7).into();
            theme.colors.muted_foreground = rgb(0x636366).into();
            theme.colors.accent = rgb(0xDFDFE7).into();
            theme.colors.accent_foreground = rgb(0x1D1D1F).into();

            theme.colors.primary = blue;
            theme.colors.primary_hover = blue_hover;
            theme.colors.primary_active = blue_active;
            theme.colors.primary_foreground = white;
            theme.colors.button_primary = blue;
            theme.colors.button_primary_hover = blue_hover;
            theme.colors.button_primary_active = blue_active;
            theme.colors.button_primary_foreground = white;
            theme.colors.ring = blue;

            theme.colors.table = rgb(0xFFFFFF).into();
            theme.colors.table_head = rgb(0xF5F5F7).into();
            theme.colors.table_head_foreground = rgb(0x636366).into();
            theme.colors.table_even = rgb(0xFAFAFC).into();
            theme.colors.table_hover = rgb(0xEFEFF5).into();
            theme.colors.table_active = rgb(0xE6F1FF).into();
            theme.colors.table_active_border = blue;
            theme.colors.table_row_border = rgb(0xECECF0).into();
        }
    });
    APPLIED_MODE.store(mode_tag, Ordering::Relaxed);
}

pub struct JsonSyntaxColors {
    pub key: Hsla,
    pub string: Hsla,
    pub number: Hsla,
    pub keyword: Hsla,
    pub punctuation: Hsla,
}

pub fn json_syntax_colors(is_dark: bool) -> JsonSyntaxColors {
    if is_dark {
        JsonSyntaxColors {
            key: rgb(0x6BB5FF).into(),
            string: rgb(0x6EE7B7).into(),
            number: rgb(0xFBBF24).into(),
            keyword: rgb(0xC084FC).into(),
            punctuation: rgb(0x8E8E9A).into(),
        }
    } else {
        JsonSyntaxColors {
            key: rgb(0x005EC4).into(),
            string: rgb(0x0F7B47).into(),
            number: rgb(0xB45309).into(),
            keyword: rgb(0x7C3AED).into(),
            punctuation: rgb(0x6E6E73).into(),
        }
    }
}

/// Elevated pill background color for selected tabs so active tabs pop cleanly
/// against `theme.sidebar` in both Light and Dark appearances.
pub fn active_tab_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x3D3D49).into()
    } else {
        rgb(0xFFFFFF).into()
    }
}

/// Subtle hover background for unselected tabs.
pub fn hover_tab_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x31313B).into()
    } else {
        rgb(0xE5E5EC).into()
    }
}

/// Subtle grouped form card surface matching ShadowsocksX-NG's NSBox panel.
pub fn card_surface_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x25252B).into()
    } else {
        rgb(0xF8F8FA).into()
    }
}
