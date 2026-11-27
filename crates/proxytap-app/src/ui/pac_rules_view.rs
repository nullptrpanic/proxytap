use std::cmp::Ordering;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{Column, ColumnSort, DataTable, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme, Disableable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_core::pac::{CompiledRulesDetailed, PacRuleAction, PacRuleEntry, PacRuleSource};

use crate::platform::{show_hud_toast, write_clipboard};

use super::theme::{active_tab_bg, hover_tab_bg};
use super::window_shell::close_window_deferred;
use super::{NoticeCallback, SharedController};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacTab {
    Overview,
    UserRules,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFilter {
    All,
    Proxy,
    Direct,
    UserOnly,
}

impl RuleFilter {
    const ALL: &'static [(RuleFilter, &'static str)] = &[
        (RuleFilter::All, "全部"),
        (RuleFilter::Proxy, "走代理"),
        (RuleFilter::Direct, "直连例外"),
        (RuleFilter::UserOnly, "仅用户规则"),
    ];
}

pub fn filter_pac_entries(
    entries: &[PacRuleEntry],
    query: &str,
    action_filter: Option<PacRuleAction>,
    user_only: bool,
) -> Vec<PacRuleEntry> {
    let needle = query.trim().to_ascii_lowercase();
    entries
        .iter()
        .filter(|entry| {
            if user_only && entry.source != PacRuleSource::User {
                return false;
            }
            if let Some(action) = action_filter
                && entry.action != action
            {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            entry.domain.contains(&needle)
                || entry.expression().to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect()
}

/// Inserts or replaces an AutoProxy user rule for `domain` with `target_action`,
/// preserving comments and unrelated user rules.
pub fn upsert_user_rule(existing: &str, domain: &str, target_action: PacRuleAction) -> String {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let replacement = match target_action {
        PacRuleAction::Proxy => format!("||{normalized}"),
        PacRuleAction::Direct => format!("@@||{normalized}"),
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        let body = trimmed.strip_prefix("@@").unwrap_or(trimmed).trim();
        let stripped = body
            .strip_prefix("||")
            .or_else(|| body.strip_prefix('|'))
            .unwrap_or(body)
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !trimmed.is_empty()
            && !trimmed.starts_with('!')
            && !trimmed.starts_with('[')
            && stripped == normalized
        {
            if !replaced {
                out_lines.push(replacement.clone());
                replaced = true;
            }
            continue;
        }
        out_lines.push(line.to_string());
    }

    if !replaced {
        out_lines.push(replacement);
    }

    let mut joined = out_lines.join("\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

type CopyRuleCallback = Rc<dyn Fn(String, &mut Window, &mut App)>;
type ToggleOverrideCallback = Rc<dyn Fn(String, PacRuleAction, &mut Window, &mut App)>;

struct PacTableDelegate {
    columns: Vec<Column>,
    base_entries: Vec<PacRuleEntry>,
    entries: Vec<PacRuleEntry>,
    sort_col: Option<usize>,
    sort_dir: ColumnSort,
    on_copy: CopyRuleCallback,
    on_toggle_override: ToggleOverrideCallback,
}

impl PacTableDelegate {
    fn new(on_copy: CopyRuleCallback, on_toggle_override: ToggleOverrideCallback) -> Self {
        let columns = vec![
            Column::new("idx", "#")
                .width(px(54.))
                .min_width(px(42.))
                .max_width(px(90.))
                .text_right()
                .resizable(true)
                .movable(false),
            Column::new("action", "动作")
                .width(px(92.))
                .min_width(px(74.))
                .max_width(px(140.))
                .sortable()
                .resizable(true)
                .movable(false),
            Column::new("domain", "域名")
                .width(px(230.))
                .min_width(px(120.))
                .max_width(px(760.))
                .sortable()
                .resizable(true)
                .movable(false),
            Column::new("rule", "生效规则")
                .width(px(210.))
                .min_width(px(120.))
                .max_width(px(760.))
                .resizable(true)
                .movable(false),
            Column::new("source", "来源")
                .width(px(102.))
                .min_width(px(78.))
                .max_width(px(160.))
                .sortable()
                .resizable(true)
                .movable(false),
            Column::new("ops", "操作")
                .width(px(124.))
                .min_width(px(104.))
                .max_width(px(180.))
                .text_right()
                .selectable(false)
                .resizable(true)
                .movable(false),
        ];

        Self {
            columns,
            base_entries: Vec::new(),
            entries: Vec::new(),
            sort_col: None,
            sort_dir: ColumnSort::Default,
            on_copy,
            on_toggle_override,
        }
    }

    fn set_entries(&mut self, entries: Vec<PacRuleEntry>) {
        self.base_entries = entries;
        self.apply_sort();
    }

    fn apply_sort(&mut self) {
        self.entries = self.base_entries.clone();
        let (Some(col_ix), dir) = (self.sort_col, self.sort_dir) else {
            return;
        };
        if dir == ColumnSort::Default {
            return;
        }
        self.entries.sort_by(|a, b| {
            let ord = match col_ix {
                1 => action_rank(a.action)
                    .cmp(&action_rank(b.action))
                    .then_with(|| a.domain.cmp(&b.domain)),
                2 => a.domain.cmp(&b.domain),
                4 => source_rank(a.source)
                    .cmp(&source_rank(b.source))
                    .then_with(|| a.domain.cmp(&b.domain)),
                _ => Ordering::Equal,
            };
            if dir == ColumnSort::Descending {
                ord.reverse()
            } else {
                ord
            }
        });
    }
}

fn action_rank(action: PacRuleAction) -> u8 {
    match action {
        PacRuleAction::Proxy => 0,
        PacRuleAction::Direct => 1,
    }
}

fn source_rank(source: PacRuleSource) -> u8 {
    match source {
        PacRuleSource::User => 0,
        PacRuleSource::GfwList => 1,
    }
}

impl TableDelegate for PacTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.entries.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        self.sort_col = if sort == ColumnSort::Default {
            None
        } else {
            Some(col_ix)
        };
        self.sort_dir = sort;
        self.apply_sort();
        cx.notify();
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(cx.theme().muted_foreground)
            .child("没有匹配的 PAC 规则")
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let theme = cx.theme();
        let is_dark = theme.is_dark();
        let Some(entry) = self.entries.get(row_ix) else {
            return div().into_any_element();
        };

        match col_ix {
            0 => div()
                .w_full()
                .flex()
                .justify_end()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(format!("{}", row_ix + 1))
                .into_any_element(),
            1 => {
                let (label, color): (&str, Hsla) = match entry.action {
                    PacRuleAction::Proxy => (
                        "走代理",
                        if is_dark {
                            rgb(0x6BB5FF).into()
                        } else {
                            rgb(0x0066D6).into()
                        },
                    ),
                    PacRuleAction::Direct => (
                        "直连",
                        if is_dark {
                            rgb(0x5CE09A).into()
                        } else {
                            rgb(0x127846).into()
                        },
                    ),
                };
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(color)
                    .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(color))
                    .child(label)
                    .into_any_element()
            }
            2 => div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.foreground)
                .child(entry.domain.clone())
                .into_any_element(),
            3 => div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(entry.expression())
                .into_any_element(),
            4 => {
                let (label, bg, fg): (&str, Hsla, Hsla) = match entry.source {
                    PacRuleSource::User => (
                        "用户规则",
                        if is_dark {
                            rgb(0x133359).into()
                        } else {
                            rgb(0xE3F0FF).into()
                        },
                        if is_dark {
                            rgb(0x6BB5FF).into()
                        } else {
                            rgb(0x005EC4).into()
                        },
                    ),
                    PacRuleSource::GfwList => ("GFWList", theme.secondary, theme.muted_foreground),
                };
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(bg)
                            .text_color(fg)
                            .text_xs()
                            .child(label),
                    )
                    .into_any_element()
            }
            _ => {
                let expr = entry.expression();
                let domain = entry.domain.clone();
                let next_action = match entry.action {
                    PacRuleAction::Proxy => PacRuleAction::Direct,
                    PacRuleAction::Direct => PacRuleAction::Proxy,
                };
                let toggle_label = match next_action {
                    PacRuleAction::Direct => "改直连",
                    PacRuleAction::Proxy => "改代理",
                };
                let on_copy = Rc::clone(&self.on_copy);
                let on_toggle = Rc::clone(&self.on_toggle_override);

                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap_2p5()
                    .text_xs()
                    .child(
                        div()
                            .id(("pac-copy-row", row_ix))
                            .cursor_pointer()
                            .text_color(theme.muted_foreground)
                            .hover(|s| s.text_color(theme.foreground))
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                (on_copy)(expr.clone(), window, cx);
                            })
                            .child("复制"),
                    )
                    .child(
                        div()
                            .id(("pac-flip-row", row_ix))
                            .cursor_pointer()
                            .text_color(theme.primary)
                            .hover(|s| s.underline())
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                (on_toggle)(domain.clone(), next_action, window, cx);
                            })
                            .child(toggle_label),
                    )
                    .into_any_element()
            }
        }
    }
}

pub struct PacRulesView {
    controller: SharedController,
    on_saved: NoticeCallback,
    tab: PacTab,
    filter: RuleFilter,
    search_input: Entity<InputState>,
    editor: Entity<TextareaState>,
    table_state: Entity<TableState<PacTableDelegate>>,
    detailed: CompiledRulesDetailed,
    shown_count: usize,
    pac_script: String,
    script_lines: Arc<Vec<String>>,
    pac_url: String,
    loading: bool,
    saving: bool,
    _reload_task: Option<Task<()>>,
    _search_sub: Subscription,
}

impl PacRulesView {
    pub fn new(
        controller: SharedController,
        on_saved: NoticeCallback,
        initial_tab: PacTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("搜索域名或规则（如 github.com）…"));
        let editor = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("! 每行一条 AutoProxy 规则，例如 ||example.com 或 @@||internal.corp")
        });

        let weak_self = cx.entity().downgrade();
        let on_copy: CopyRuleCallback = Rc::new(|expr, _window, cx| {
            write_clipboard(&expr);
            show_hud_toast("已复制 PAC 规则", cx);
        });
        let on_toggle_override: ToggleOverrideCallback =
            Rc::new(move |domain, target_action, window, cx| {
                let _ = weak_self.update(cx, |this, cx| {
                    this.apply_quick_override(&domain, target_action, window, cx);
                });
            });

        let table_state = cx.new(|cx| {
            TableState::new(
                PacTableDelegate::new(on_copy, on_toggle_override),
                window,
                cx,
            )
            .col_resizable(true)
            .col_movable(false)
            .col_selectable(false)
            .row_selectable(true)
            .sortable(true)
        });

        let search_sub = cx.subscribe_in(
            &search_input,
            window,
            |this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.recompute_filtered(cx);
                }
            },
        );

        let mut view = Self {
            controller,
            on_saved,
            tab: initial_tab,
            filter: RuleFilter::All,
            search_input,
            editor,
            table_state,
            detailed: CompiledRulesDetailed::default(),
            shown_count: 0,
            pac_script: String::new(),
            script_lines: Arc::new(Vec::new()),
            pac_url: String::new(),
            loading: true,
            saving: false,
            _reload_task: None,
            _search_sub: search_sub,
        };
        view.reload(window, cx);
        view
    }

    pub fn select_tab(&mut self, tab: PacTab, cx: &mut Context<Self>) {
        self.tab = tab;
        cx.notify();
    }

    pub fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let user_text = self.controller.get_user_rules();
        self.editor
            .update(cx, |s, cx| s.set_value(user_text, window, cx));
        self.loading = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        // Storing the task cancels any superseded in-flight compilation automatically.
        self._reload_task = Some(cx.spawn_in(window, async move |weak, cx| {
            let (detailed, pac_js, pac_url, script_lines) = cx
                .background_executor()
                .spawn(async move {
                    let (detailed, pac_js, pac_url) = ctrl.pac_overview();
                    let script_lines: Vec<String> = pac_js.lines().map(ToOwned::to_owned).collect();
                    (detailed, pac_js, pac_url, script_lines)
                })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| {
                this.detailed = detailed;
                this.pac_script = pac_js;
                this.script_lines = Arc::new(script_lines);
                this.pac_url = pac_url;
                this.loading = false;
                this.recompute_filtered(cx);
            });
        }));
    }

    fn recompute_filtered(&mut self, cx: &mut Context<Self>) {
        let query = self.search_input.read(cx).value().to_string();
        let action_filter = match self.filter {
            RuleFilter::Proxy => Some(PacRuleAction::Proxy),
            RuleFilter::Direct => Some(PacRuleAction::Direct),
            RuleFilter::All | RuleFilter::UserOnly => None,
        };
        let user_only = self.filter == RuleFilter::UserOnly;
        let matched = filter_pac_entries(&self.detailed.entries, &query, action_filter, user_only);
        self.shown_count = matched.len();
        self.table_state.update(cx, |table, cx| {
            table.delegate_mut().set_entries(matched);
            cx.notify();
        });
        cx.notify();
    }

    fn apply_quick_override(
        &mut self,
        domain: &str,
        target_action: PacRuleAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.saving {
            return;
        }
        let current_text = self.editor.read(cx).value().to_string();
        let updated_text = upsert_user_rule(&current_text, domain, target_action);
        self.saving = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        let text_for_save = updated_text.clone();
        let hud_msg = match target_action {
            PacRuleAction::Direct => "已添加直连例外",
            PacRuleAction::Proxy => "已添加代理规则",
        };
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    ctrl.set_user_rules(&text_for_save)?;
                    let (detailed, pac_js, pac_url) = ctrl.pac_overview();
                    let script_lines: Vec<String> = pac_js.lines().map(ToOwned::to_owned).collect();
                    Ok::<_, proxytap_tray::ControllerError>((
                        detailed,
                        pac_js,
                        pac_url,
                        script_lines,
                    ))
                })
                .await;

            let _ = weak.update_in(cx, |this, window, cx| {
                this.saving = false;
                match res {
                    Ok((detailed, pac_js, pac_url, script_lines)) => {
                        this.editor
                            .update(cx, |s, cx| s.set_value(updated_text, window, cx));
                        this.detailed = detailed;
                        this.pac_script = pac_js;
                        this.script_lines = Arc::new(script_lines);
                        this.pac_url = pac_url;
                        this.recompute_filtered(cx);
                        (this.on_saved)(None, false, cx);
                        show_hud_toast(hud_msg, cx);
                    }
                    Err(err) => {
                        (this.on_saved)(Some(err.to_string()), true, cx);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let text = self.editor.read(cx).value().to_string();
        self.saving = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        let on_saved = self.on_saved.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.set_user_rules(&text) })
                .await;
            if weak
                .update_in(cx, |this, window, cx| {
                    this.saving = false;
                    match res {
                        Ok(_) => {
                            (this.on_saved)(None, false, cx);
                            show_hud_toast("已更新 PAC 规则", cx);
                            close_window_deferred(window, cx);
                        }
                        Err(err) => {
                            (this.on_saved)(Some(err.to_string()), true, cx);
                            cx.notify();
                        }
                    }
                })
                .is_err()
            {
                let _ = cx.update(|_window, cx| {
                    (on_saved)(None, false, cx);
                });
            }
        })
        .detach();
    }
}

impl Render for PacRulesView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();

        let tabs = [
            (
                PacTab::Overview,
                if self.loading {
                    "全部规则".to_string()
                } else {
                    format!("全部规则 ({})", self.detailed.entries.len())
                },
            ),
            (
                PacTab::UserRules,
                if self.loading {
                    "用户规则".to_string()
                } else {
                    format!("用户规则 ({})", self.detailed.user_count)
                },
            ),
            (PacTab::Script, "PAC 脚本".to_string()),
        ];

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_4()
                    .py_2p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .children(tabs.into_iter().enumerate().map(|(i, (tab, label))| {
                        let active = self.tab == tab;
                        div()
                            .id(("pac-tab", i))
                            .px_4()
                            .py_1p5()
                            .rounded(px(7.))
                            .border_1()
                            .border_color(if active {
                                theme.border
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .bg(if active {
                                active_tab_bg(is_dark)
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .when(!active, |el| el.hover(|s| s.bg(hover_tab_bg(is_dark))))
                            .text_sm()
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(if active {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.tab = tab;
                                cx.notify();
                            }))
                            .child(label)
                    })),
            )
            .child(match self.tab {
                PacTab::Overview => self.render_overview(&theme, is_dark, cx),
                PacTab::UserRules => self.render_user_rules(&theme, cx),
                PacTab::Script => self.render_script(&theme, cx),
            })
    }
}

impl PacRulesView {
    fn render_overview(
        &self,
        theme: &gpui_kit::component::Theme,
        is_dark: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let total = self.detailed.entries.len();
        let proxy_count = self.detailed.compiled.proxy_domains.len();
        let direct_count = self.detailed.compiled.direct_domains.len();
        let user_count = self.detailed.user_count;
        let gfw_count = self.detailed.gfwlist_count;
        let shown = self.shown_count;
        let pac_url = self.pac_url.clone();
        let pac_url_copy = pac_url.clone();

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .py_3()
                    .border_b_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(div().flex_1().child(Input::new(&self.search_input)))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .p_0p5()
                                    .rounded(px(7.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.sidebar)
                                    .children(RuleFilter::ALL.iter().enumerate().map(
                                        |(i, (f, label))| {
                                            let active = self.filter == *f;
                                            let target = *f;
                                            div()
                                                .id(("pac-filter", i))
                                                .px_3()
                                                .py_1()
                                                .rounded(px(5.))
                                                .bg(if active {
                                                    active_tab_bg(is_dark)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if active {
                                                    theme.foreground
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .text_xs()
                                                .font_weight(if active {
                                                    FontWeight::SEMIBOLD
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .cursor_pointer()
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        this.filter = target;
                                                        this.recompute_filtered(cx);
                                                    },
                                                ))
                                                .child(*label)
                                        },
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(if self.loading {
                                "正在加载并合并 PAC 规则…".to_string()
                            } else {
                                format!(
                                    "整体生效规则：共 {total} 条（走代理 {proxy_count} · 直连例外 {direct_count} · 用户规则 {user_count} · GFWList {gfw_count}）；拖动表头边缘可调整列宽。"
                                )
                            }),
                    ),
            )
            .child(div().flex_1().min_h(px(0.)).child(if self.loading {
                div()
                    .size_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child("正在加载规则…")
                    .into_any_element()
            } else {
                DataTable::new(&self.table_state)
                    .bordered(false)
                    .stripe(true)
                    .scrollbar_visible(true, true)
                    .scrollbar_mode(ScrollbarMode::Always)
                    .into_any_element()
            }))
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_4()
                    .py_2p5()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!("显示 {shown} / {total} 条 · {pac_url}")),
                    )
                    .child(Button::new("pac-copy-url").label("复制 PAC 地址").on_click(
                        cx.listener(move |_this, _, _window, cx| {
                            write_clipboard(&pac_url_copy);
                            show_hud_toast("已复制 PAC 地址", cx);
                        }),
                    )),
            )
            .into_any_element()
    }

    fn render_user_rules(
        &self,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(
                                "AutoProxy 语法，与 GFWList 合并生成整体 PAC。|| 匹配域名走代理，@@ 表示直连例外，! 开头为注释。",
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .child(Textarea::new(&self.editor).h_full()),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .px_5()
                    .py_3()
                    .flex()
                    .justify_end()
                    .gap_2p5()
                    .child(
                        Button::new("pac-cancel")
                            .min_w(px(88.))
                            .label("取消")
                            .disabled(self.saving)
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("pac-save")
                            .min_w(px(136.))
                            .primary()
                            .label(if self.saving {
                                "保存中…"
                            } else {
                                "保存并更新 PAC"
                            })
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save(window, cx);
                            })),
                    ),
            )
            .into_any_element()
    }

    fn render_script(
        &self,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lines = Arc::clone(&self.script_lines);
        let line_count = lines.len();
        let pac_url = self.pac_url.clone();
        let pac_url_copy = pac_url.clone();
        let pac_script_copy = self.pac_script.clone();
        let muted = theme.muted_foreground;
        let fg = theme.foreground;

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .py_2p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_family("Menlo")
                            .text_color(theme.muted_foreground)
                            .child(format!("{pac_url}  ({line_count} 行)")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("pac-script-copy-url")
                                    .label("复制地址")
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&pac_url_copy);
                                        show_hud_toast("已复制 PAC 地址", cx);
                                    })),
                            )
                            .child(
                                Button::new("pac-script-copy-body")
                                    .label("复制完整脚本")
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&pac_script_copy);
                                        show_hud_toast("已复制 PAC 脚本", cx);
                                    })),
                            ),
                    ),
            )
            .child(
                div().flex_1().min_h(px(0.)).child(
                    uniform_list("pac-script-list", line_count, move |range, _window, _cx| {
                        range
                            .filter_map(|ix| lines.get(ix).map(|line| (ix, line)))
                            .map(|(ix, line)| {
                                div()
                                    .w_full()
                                    .h(px(22.))
                                    .px_3()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .child(
                                        div()
                                            .w(px(48.))
                                            .flex()
                                            .justify_end()
                                            .text_color(muted.opacity(0.65))
                                            .child(format!("{}", ix + 1)),
                                    )
                                    .child(
                                        div()
                                            .whitespace_nowrap()
                                            .text_color(fg)
                                            .child(line.clone()),
                                    )
                            })
                            .collect()
                    })
                    .size_full(),
                ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use proxytap_core::pac::{PacRuleAction, PacRuleEntry, PacRuleSource};

    use super::{filter_pac_entries, upsert_user_rule};

    #[test]
    fn filter_pac_entries_supports_query_action_and_user_only() {
        let entries = vec![
            PacRuleEntry {
                domain: "github.com".to_string(),
                action: PacRuleAction::Proxy,
                source: PacRuleSource::User,
            },
            PacRuleEntry {
                domain: "example.cn".to_string(),
                action: PacRuleAction::Direct,
                source: PacRuleSource::User,
            },
            PacRuleEntry {
                domain: "google.com".to_string(),
                action: PacRuleAction::Proxy,
                source: PacRuleSource::GfwList,
            },
        ];

        assert_eq!(filter_pac_entries(&entries, "git", None, false).len(), 1);
        assert_eq!(
            filter_pac_entries(&entries, "", Some(PacRuleAction::Direct), false).len(),
            1
        );
        assert_eq!(filter_pac_entries(&entries, "", None, true).len(), 2);
        assert_eq!(
            filter_pac_entries(&entries, "@@||example", Some(PacRuleAction::Direct), true).len(),
            1
        );
    }

    #[test]
    fn upsert_user_rule_replaces_existing_domain_and_preserves_comments() {
        let initial = "! custom rules\n||github.com\n@@||internal.corp\n";
        let updated = upsert_user_rule(initial, "github.com", PacRuleAction::Direct);
        assert_eq!(
            updated,
            "! custom rules\n@@||github.com\n@@||internal.corp\n"
        );

        let appended = upsert_user_rule(&updated, "openai.com", PacRuleAction::Proxy);
        assert_eq!(
            appended,
            "! custom rules\n@@||github.com\n@@||internal.corp\n||openai.com\n"
        );
    }
}
