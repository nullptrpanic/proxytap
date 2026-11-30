use std::sync::atomic::{AtomicU8, Ordering};

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, Window, WindowAppearance, px, rgb, rgba};

// 0 = uninitialized, 1 = light applied, 2 = dark applied
static APPLIED_MODE: AtomicU8 = AtomicU8::new(0);

/// Synchronizes GPUI theme with macOS Light/Dark appearance and applies
/// native macOS Sequoia colors, refined soft borders, and crisp compact typography.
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
        // Native macOS desktop control typography (13–14px controls, crisp 12px captions).
        theme.font_size = px(14.);
        theme.mono_font_size = px(12.5);
        theme.radius = px(6.);
        theme.radius_lg = px(8.);

        if theme.is_dark() {
            let blue: Hsla = rgb(0x0A84FF).into();
            let blue_hover: Hsla = rgb(0x2E96FF).into();
            let blue_active: Hsla = rgb(0x006CE0).into();
            let white: Hsla = rgb(0xFFFFFF).into();

            theme.colors.background = rgb(0x1C1C20).into();
            theme.colors.foreground = rgb(0xF5F5F7).into();
            theme.colors.sidebar = rgb(0x232329).into();
            theme.colors.sidebar_foreground = rgb(0xF5F5F7).into();
            theme.colors.border = rgb(0x34343E).into();
            theme.colors.input = rgb(0x3D3D49).into();
            theme.colors.popover = rgb(0x282830).into();
            theme.colors.popover_foreground = rgb(0xF5F5F7).into();
            theme.colors.secondary = rgb(0x32323C).into();
            theme.colors.secondary_foreground = rgb(0xF5F5F7).into();
            theme.colors.muted = rgb(0x2A2A32).into();
            theme.colors.muted_foreground = rgb(0x9A9AA6).into();
            theme.colors.accent = rgb(0x383844).into();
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
            theme.colors.table = rgb(0x1C1C20).into();
            theme.colors.table_head = rgb(0x232329).into();
            theme.colors.table_head_foreground = rgb(0x9A9AA6).into();
            theme.colors.table_even = rgb(0x212127).into();
            theme.colors.table_hover = rgb(0x2C2C35).into();
            theme.colors.table_active = rgb(0x173152).into();
            theme.colors.table_active_border = blue;
            theme.colors.table_row_border = rgb(0x2A2A32).into();
        } else {
            let blue: Hsla = rgb(0x007AFF).into();
            let blue_hover: Hsla = rgb(0x0066D6).into();
            let blue_active: Hsla = rgb(0x0055B8).into();
            let white: Hsla = rgb(0xFFFFFF).into();

            theme.colors.background = rgb(0xFFFFFF).into();
            theme.colors.foreground = rgb(0x1D1D1F).into();
            theme.colors.sidebar = rgb(0xF5F5F7).into();
            theme.colors.sidebar_foreground = rgb(0x1D1D1F).into();
            theme.colors.border = rgb(0xE2E2E8).into();
            theme.colors.input = rgb(0xD4D4DC).into();
            theme.colors.popover = rgb(0xFFFFFF).into();
            theme.colors.popover_foreground = rgb(0x1D1D1F).into();
            theme.colors.secondary = rgb(0xECECF1).into();
            theme.colors.secondary_foreground = rgb(0x1D1D1F).into();
            theme.colors.muted = rgb(0xF3F3F6).into();
            theme.colors.muted_foreground = rgb(0x6E6E73).into();
            theme.colors.accent = rgb(0xE5E5EC).into();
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
            theme.colors.table_head_foreground = rgb(0x6E6E73).into();
            theme.colors.table_even = rgb(0xFAFAFC).into();
            theme.colors.table_hover = rgb(0xEFEFF5).into();
            theme.colors.table_active = rgb(0xE6F1FF).into();
            theme.colors.table_active_border = blue;
            theme.colors.table_row_border = rgb(0xEFEFF3).into();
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

/// Elevated pill background for selected top-level Preferences tabs.
pub fn active_tab_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x363642).into()
    } else {
        rgb(0xFFFFFF).into()
    }
}

/// Subtle hover background for unselected tabs.
pub fn hover_tab_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x2D2D37).into()
    } else {
        rgb(0xEAEAF0).into()
    }
}

/// Soft inset track background for macOS-style segmented controls.
pub fn segmented_track_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x18181D).into()
    } else {
        rgb(0xEBEBF0).into()
    }
}

/// Elevated thumb background inside a segmented control (paired with `.shadow_xs()`).
pub fn segmented_active_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x383845).into()
    } else {
        rgb(0xFFFFFF).into()
    }
}

/// Subtle recessed section card background on the main detail canvas.
pub fn section_card_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x23232A).into()
    } else {
        rgb(0xF8F8FA).into()
    }
}

/// Elevated list/detail card surface (pure white in Light, lifted charcoal in Dark).
pub fn elevated_card_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x282830).into()
    } else {
        rgb(0xFFFFFF).into()
    }
}

/// Ultra-subtle hairline border for cards & chips without harsh wireframe lines.
pub fn soft_border(is_dark: bool) -> Hsla {
    if is_dark {
        rgba(0xFFFFFF18).into()
    } else {
        rgba(0x00000014).into()
    }
}

/// Soft neutral pill background (borderless chips & tags).
pub fn soft_pill_bg(is_dark: bool) -> Hsla {
    if is_dark {
        rgba(0xFFFFFF14).into()
    } else {
        rgba(0x0000000C).into()
    }
}

pub fn success_color(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0x30D158).into()
    } else {
        rgb(0x248A3D).into()
    }
}

pub fn warning_color(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0xFF9F0A).into()
    } else {
        rgb(0xC26600).into()
    }
}

pub fn danger_color(is_dark: bool) -> Hsla {
    if is_dark {
        rgb(0xFF453A).into()
    } else {
        rgb(0xD70015).into()
    }
}
