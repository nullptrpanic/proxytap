//! Reusable hoverable full-text tooltips that support native drag selection,
//! `⌘C` / `⌘A`, and macOS right-click Copy/Select All without extra button chrome.

use gpui_kit::base::{TextSelection, TextSelectionHandle};
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::input::{Copy, InputState, SelectAll};
use gpui_kit::component::native_menu::NativeMenu;
use gpui_kit::*;
use proxytap_i18n::t;
use proxytap_tray::AppLanguage;

use crate::platform::{show_hud_toast, write_clipboard};

use super::selectable_text::{LineSelectionTracker, SelectableText};

const TOOLTIP_KEY_CONTEXT: &str = "HoverTextTooltip";

/// Default visual column budget per display line (~460-500px at `text_xs`).
pub const DEFAULT_TOOLTIP_MAX_COLS: usize = 76;
/// Maximum display lines shown in a hover popover (copy-all still copies full raw text).
pub const DEFAULT_TOOLTIP_MAX_LINES: usize = 16;

/// Tracks the active UI language globally so hover tooltips localize their context menu
/// and copy toast without forcing every call site to thread `AppLanguage`.
#[derive(Clone, Copy)]
struct ActiveUiLanguage(AppLanguage);

impl Global for ActiveUiLanguage {}

pub fn set_active_ui_language(lang: AppLanguage, cx: &mut App) {
    cx.set_global(ActiveUiLanguage(lang));
}

fn active_ui_language(cx: &App) -> AppLanguage {
    cx.try_global::<ActiveUiLanguage>()
        .map(|g| g.0)
        .unwrap_or_default()
}

/// Registers global `⌘C`/`Ctrl+C` and `⌘A`/`Ctrl+A` keybindings for hoverable text tooltips.
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-a", SelectAll, Some(TOOLTIP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-a", SelectAll, Some(TOOLTIP_KEY_CONTEXT)),
        KeyBinding::new("cmd-c", Copy, Some(TOOLTIP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-c", Copy, Some(TOOLTIP_KEY_CONTEXT)),
    ]);
}

/// Describes how a wrapped display line originally joined to the next line, so
/// dragging across soft-wrapped URLs copies back the exact unbroken original string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineBreakAfter {
    None,
    SoftJoin,
    SoftSpace,
    HardNewline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedLine {
    pub text: String,
    pub break_after: LineBreakAfter,
}

/// Returns true when `text` has meaningful non-empty content worth displaying on hover.
pub fn has_tooltip_content(text: &str) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty() && trimmed != "—"
}

fn char_display_cols(c: char) -> usize {
    let cp = c as u32;
    let is_wide = matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE6F
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F000..=0x1FAFF
            | 0x20000..=0x2FFFD
            | 0x30000..=0x3FFFD
    );
    if is_wide { 2 } else { 1 }
}

fn is_soft_break_after(c: char) -> bool {
    matches!(
        c,
        ' ' | '/' | '?' | '&' | '=' | ',' | ';' | ':' | '-' | '_' | '.' | '|'
    )
}

fn truncate_line_with_ellipsis(text: &str, max_line_cols: usize) -> String {
    let budget = max_line_cols.saturating_sub(1);
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in text.chars() {
        let w = char_display_cols(ch);
        if cols + w > budget {
            break;
        }
        out.push(ch);
        cols += w;
    }
    let trimmed = out.trim_end();
    format!("{trimmed}…")
}

/// Wraps `text` into display lines bounded by visual column width and maximum line count.
///
/// GPUI lays out tooltips with `AvailableSpace::min_size()`, so pre-wrapping lines and
/// rendering each line with `whitespace_nowrap()` guarantees crisp natural widths for both
/// short strings with spaces and long unbroken URLs.
pub fn wrap_tooltip_lines(text: &str, max_line_cols: usize, max_lines: usize) -> Vec<WrappedLine> {
    let max_cols = max_line_cols.max(8);
    let max_lines = max_lines.max(1);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");

    let mut out: Vec<WrappedLine> = Vec::new();
    let mut overflowed = false;

    let paragraphs: Vec<&str> = normalized.split('\n').collect();
    'outer: for (para_idx, raw_para) in paragraphs.iter().enumerate() {
        let has_next_para = para_idx + 1 < paragraphs.len();
        let para = raw_para.replace('\t', "  ");

        if para.is_empty() {
            if out.len() >= max_lines {
                overflowed = true;
                break 'outer;
            }
            out.push(WrappedLine {
                text: String::new(),
                break_after: if has_next_para {
                    LineBreakAfter::HardNewline
                } else {
                    LineBreakAfter::None
                },
            });
            continue;
        }

        let mut buf = String::new();
        let mut cols = 0usize;
        // (byte_index_in_buf, cols_at_break, was_space)
        let mut last_break: Option<(usize, usize, bool)> = None;

        for ch in para.chars() {
            let w = char_display_cols(ch);
            if cols + w > max_cols && !buf.is_empty() {
                if out.len() >= max_lines {
                    overflowed = true;
                    break 'outer;
                }
                let (head, tail, break_after) = if let Some((split_idx, break_cols, was_space)) =
                    last_break
                    && break_cols >= max_cols / 2
                    && split_idx > 0
                    && split_idx <= buf.len()
                {
                    let raw_head = &buf[..split_idx];
                    let tail = buf[split_idx..].to_string();
                    if was_space {
                        (
                            raw_head.trim_end_matches(' ').to_string(),
                            tail,
                            LineBreakAfter::SoftSpace,
                        )
                    } else {
                        (raw_head.to_string(), tail, LineBreakAfter::SoftJoin)
                    }
                } else {
                    (
                        std::mem::take(&mut buf),
                        String::new(),
                        LineBreakAfter::SoftJoin,
                    )
                };

                out.push(WrappedLine {
                    text: head,
                    break_after,
                });

                buf = tail;
                cols = buf.chars().map(char_display_cols).sum();
                last_break = None;
                // Re-scan carried tail for any soft break point in case tail is long.
                let mut scan_cols = 0usize;
                for (byte_ix, tail_ch) in buf.char_indices() {
                    scan_cols += char_display_cols(tail_ch);
                    if is_soft_break_after(tail_ch) {
                        last_break =
                            Some((byte_ix + tail_ch.len_utf8(), scan_cols, tail_ch == ' '));
                    }
                }
            }

            buf.push(ch);
            cols += w;
            if is_soft_break_after(ch) {
                last_break = Some((buf.len(), cols, ch == ' '));
            }
        }

        if !buf.is_empty() {
            if out.len() >= max_lines {
                overflowed = true;
                break 'outer;
            }
            out.push(WrappedLine {
                text: buf,
                break_after: if has_next_para {
                    LineBreakAfter::HardNewline
                } else {
                    LineBreakAfter::None
                },
            });
        }
    }

    if overflowed && let Some(last) = out.last_mut() {
        last.text = truncate_line_with_ellipsis(&last.text, max_cols);
        last.break_after = LineBreakAfter::None;
    } else if let Some(last) = out.last_mut() {
        last.break_after = LineBreakAfter::None;
    }

    out
}

/// Rejoins selected slices across wrapped display lines, restoring unbroken URLs on soft
/// wraps while preserving spaces and real newlines.
pub fn join_selected_lines(lines: &[WrappedLine], selections: &[Option<String>]) -> String {
    let mut out = String::new();
    let mut prev_ix: Option<usize> = None;

    for (ix, maybe_slice) in selections.iter().enumerate() {
        let Some(slice) = maybe_slice.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(prev) = prev_ix {
            if prev + 1 == ix {
                match lines
                    .get(prev)
                    .map(|l| l.break_after)
                    .unwrap_or(LineBreakAfter::None)
                {
                    LineBreakAfter::SoftJoin => {}
                    LineBreakAfter::SoftSpace => out.push(' '),
                    LineBreakAfter::HardNewline | LineBreakAfter::None => out.push('\n'),
                }
            } else {
                out.push('\n');
            }
        }
        out.push_str(slice);
        prev_ix = Some(ix);
    }

    out
}

struct EmptyTooltipView;

impl Render for EmptyTooltipView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

struct HoverTextTooltip {
    raw_text: String,
    lines: Vec<WrappedLine>,
    mono: bool,
    focus_handle: FocusHandle,
    select_all: bool,
    handles: Vec<(TextSelectionHandle, Subscription)>,
    tracker: LineSelectionTracker,
}

impl HoverTextTooltip {
    fn new(raw_text: String, mono: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let lines = wrap_tooltip_lines(
            &raw_text,
            DEFAULT_TOOLTIP_MAX_COLS,
            DEFAULT_TOOLTIP_MAX_LINES,
        );
        let mut handles = Vec::with_capacity(lines.len());
        for _ in 0..lines.len() {
            let handle = TextSelectionHandle::new("", cx);
            let sub = handle.refresh_window_on_change(window, cx);
            handles.push((handle, sub));
        }
        Self {
            raw_text,
            lines,
            mono,
            focus_handle: cx.focus_handle(),
            select_all: false,
            handles,
            tracker: LineSelectionTracker::new(),
        }
    }

    fn selected_or_full_text(&self, window: &mut Window, cx: &mut App) -> String {
        if self.select_all {
            return self.raw_text.clone();
        }
        let tracked = join_selected_lines(&self.lines, &self.tracker.snapshot());
        if !tracked.is_empty() {
            return tracked;
        }
        let fallback = TextSelection::selected_text(window, cx);
        if !fallback.is_empty() {
            return fallback;
        }
        self.raw_text.clone()
    }
}

impl Render for HoverTextTooltip {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let selection_color = theme.primary.opacity(0.28);
        let mono = self.mono;
        let select_all = self.select_all;
        self.tracker.reset(self.lines.len());

        let mut col = div().flex().flex_col().gap(px(1.));
        for (ix, line) in self.lines.iter().enumerate() {
            let display_text: SharedString = if line.text.is_empty() {
                " ".into()
            } else {
                line.text.clone().into()
            };
            let handle = self.handles[ix].0.clone();
            let tracker = self.tracker.clone();
            let mut row = div().text_xs().line_height(px(16.)).whitespace_nowrap();
            if mono {
                row = row.font_family("Menlo");
            }
            col = col.child(
                row.child(
                    SelectableText::new(
                        handle,
                        display_text,
                        ix as u64,
                        selection_color,
                        select_all,
                    )
                    .with_line_tracker(tracker, ix),
                ),
            );
        }

        // Outer wrapper keeps `.m_3()` margin inside GPUI's `tooltip_bounds`, acting as an
        // invisible hover bridge from the cursor into the popover card.
        div().child(
            div()
                .id("hover-text-tooltip-card")
                .track_focus(&self.focus_handle)
                .key_context(TOOLTIP_KEY_CONTEXT)
                .occlude()
                .m_3()
                .px_2p5()
                .py_1p5()
                .bg(theme.tokens.popover)
                .text_color(theme.popover_foreground)
                .border_1()
                .border_color(theme.border)
                .shadow_md()
                .rounded(theme.radius)
                .font_family(theme.font_family.clone())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, event: &MouseDownEvent, window, cx| {
                        window.focus(&this.focus_handle, cx);
                        if event.click_count >= 3 {
                            TextSelection::clear(window, cx);
                            this.select_all = true;
                            cx.notify();
                        } else if this.select_all {
                            this.select_all = false;
                            cx.notify();
                        }
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|this, event: &MouseDownEvent, window, cx| {
                        window.focus(&this.focus_handle, cx);
                        cx.stop_propagation();
                        let lang = active_ui_language(cx);
                        let copy_label = t!(lang, "common.copy");
                        let select_all_label = t!(lang, "common.select_all");
                        NativeMenu::new()
                            .menu(copy_label, Box::new(Copy))
                            .menu(select_all_label, Box::new(SelectAll))
                            .show(event.position, window, cx);
                    }),
                )
                .on_action(cx.listener(|this, _: &SelectAll, window, cx| {
                    TextSelection::clear(window, cx);
                    this.select_all = true;
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &Copy, window, cx| {
                    let text = this.selected_or_full_text(window, cx);
                    if !text.is_empty() {
                        write_clipboard(&text);
                        let lang = active_ui_language(cx);
                        show_hud_toast(t!(lang, "window.banner.copied"), cx);
                    }
                }))
                .child(col),
        )
    }
}

/// Builds a hoverable, selectable, `⌘C`/right-click copyable tooltip view for `text`.
pub fn build_text_tooltip(text: &str, mono: bool, window: &mut Window, cx: &mut App) -> AnyView {
    if !has_tooltip_content(text) {
        return cx.new(|_| EmptyTooltipView).into();
    }
    let raw = text.to_string();
    cx.new(|cx| HoverTextTooltip::new(raw, mono, window, cx))
        .into()
}

/// Extension helpers for attaching hoverable full-text tooltips to any stateful element.
pub trait HoverTooltipExt: StatefulInteractiveElement + Sized {
    /// Attaches a hoverable selectable full-text tooltip whenever `text` is non-empty.
    fn full_text_tooltip(self, text: impl Into<String>, mono: bool) -> Self {
        let text = text.into();
        if !has_tooltip_content(&text) {
            return self;
        }
        self.hoverable_tooltip(move |window, cx| build_text_tooltip(&text, mono, window, cx))
    }

    /// Attaches a hoverable selectable tooltip that lazily reads the live text of an
    /// `InputState`. NEVER use on password / masked inputs.
    fn input_value_tooltip(self, state: &Entity<InputState>, mono: bool) -> Self {
        let state = state.clone();
        self.hoverable_tooltip(move |window, cx| {
            let value = state.read(cx).value().to_string();
            build_text_tooltip(&value, mono, window, cx)
        })
    }
}

impl<E: StatefulInteractiveElement> HoverTooltipExt for E {}

#[cfg(test)]
mod tests {
    use super::{LineBreakAfter, has_tooltip_content, join_selected_lines, wrap_tooltip_lines};

    #[test]
    fn has_tooltip_content_accepts_short_values_and_skips_empty_or_dash() {
        assert!(!has_tooltip_content(""));
        assert!(!has_tooltip_content("   \n\t "));
        assert!(!has_tooltip_content("—"));
        assert!(has_tooltip_content("*"));
        assert!(has_tooltip_content("/v1/health"));
        assert!(has_tooltip_content("*://*.feishu.cn/*"));
    }

    #[test]
    fn wraps_long_url_cleanly_and_rejoins_without_stray_newlines() {
        let url = "*://internal-api-security.larkoffice.com/lark/security/terminal/device/registration/finish";
        let lines = wrap_tooltip_lines(url, 48, 10);
        assert!(lines.len() >= 2);
        assert_eq!(lines[0].break_after, LineBreakAfter::SoftJoin);
        assert_eq!(lines.last().unwrap().break_after, LineBreakAfter::None);

        let all_selected: Vec<Option<String>> =
            lines.iter().map(|l| Some(l.text.clone())).collect();
        assert_eq!(join_selected_lines(&lines, &all_selected), url);
    }

    #[test]
    fn wraps_spaces_and_hard_newlines_preserving_semantics_on_copy() {
        let text = "first line with several words that should wrap\nsecond line";
        let lines = wrap_tooltip_lines(text, 24, 10);
        assert!(lines.len() >= 3);

        let all_selected: Vec<Option<String>> =
            lines.iter().map(|l| Some(l.text.clone())).collect();
        assert_eq!(join_selected_lines(&lines, &all_selected), text);
    }

    #[test]
    fn handles_multibyte_cjk_without_utf8_boundary_panic() {
        let text = "飞书桌面端安全终端设备注册上报阻断与改写策略规则名称超长测试示例";
        let lines = wrap_tooltip_lines(text, 20, 10);
        assert!(lines.len() >= 3);
        let all_selected: Vec<Option<String>> =
            lines.iter().map(|l| Some(l.text.clone())).collect();
        assert_eq!(join_selected_lines(&lines, &all_selected), text);
    }

    #[test]
    fn truncates_excess_lines_with_ellipsis() {
        let text = (0..30)
            .map(|i| format!("line-{i:02}-payload"))
            .collect::<Vec<_>>()
            .join("\n");
        let lines = wrap_tooltip_lines(&text, 40, 4);
        assert_eq!(lines.len(), 4);
        assert!(lines[3].text.ends_with('…'));
        assert_eq!(lines[3].break_after, LineBreakAfter::None);
    }
}
