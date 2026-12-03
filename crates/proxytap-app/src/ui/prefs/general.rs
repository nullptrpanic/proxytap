use std::sync::Arc;

use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{Select, SelectEvent, SelectItem, SelectState};
use gpui_kit::component::{Icon, IndexPath, Sizable};
use gpui_kit::*;
use proxytap_core::pac::effective_connect_host;
use proxytap_i18n::{t, tf};
use proxytap_tray::config::AppLanguage;

use crate::platform::format_byte_size;

use super::super::i18n::format_controller_error;
use super::super::theme::{section_card_bg, soft_border};
use super::super::tooltip::HoverTooltipExt;
use super::super::window_shell::restore_window_focus;
use super::transparent::ServerSelection;
use super::widgets::aligned_row;
use super::{PrefsTab, PrefsView};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LanguageChoice {
    lang: AppLanguage,
    label: &'static str,
}

impl SelectItem for LanguageChoice {
    type Value = AppLanguage;

    fn title(&self) -> SharedString {
        self.label.into()
    }

    fn value(&self) -> &Self::Value {
        &self.lang
    }
}

pub(super) fn language_choices() -> Vec<LanguageChoice> {
    AppLanguage::ALL
        .iter()
        .map(|&lang| LanguageChoice {
            lang,
            label: lang.native_name(),
        })
        .collect()
}

pub(super) fn language_index(lang: AppLanguage) -> IndexPath {
    let row = AppLanguage::ALL
        .iter()
        .position(|&item| item == lang)
        .unwrap_or(0);
    IndexPath::default().row(row)
}

pub(super) struct GeneralHttpPacState {
    pub(super) language_select: Entity<SelectState<Vec<LanguageChoice>>>,
    pub(super) launch_at_login: bool,
    pub(super) log_dir_input: Entity<InputState>,
    pub(super) log_max_mb_input: Entity<InputState>,
    pub(super) http_host_input: Entity<InputState>,
    pub(super) http_port_input: Entity<InputState>,
    pub(super) pac_port_input: Entity<InputState>,
    pub(super) gfwlist_url_input: Entity<InputState>,
    pub(super) log_size_bytes: u64,
    pub(super) pac_last_updated: Option<String>,
    pub(super) pac_rule_count: usize,
    pub(super) cleared_hint: bool,
}

impl GeneralHttpPacState {
    pub(super) fn new(
        initial_lang: AppLanguage,
        subscriptions: &mut Vec<Subscription>,
        window: &mut Window,
        cx: &mut Context<PrefsView>,
    ) -> Self {
        let language_select = cx.new(|cx| {
            SelectState::new(
                language_choices(),
                Some(language_index(initial_lang)),
                window,
                cx,
            )
        });
        let log_dir_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("~/Library/Logs/ProxyTap"));
        let log_max_mb_input = cx.new(|cx| InputState::new(window, cx).placeholder("10"));
        let http_host_input = cx.new(|cx| InputState::new(window, cx).placeholder("127.0.0.1"));
        let http_port_input = cx.new(|cx| InputState::new(window, cx).placeholder("1087"));
        let pac_port_input = cx.new(|cx| InputState::new(window, cx).placeholder("1089"));
        let gfwlist_url_input = cx.new(|cx| InputState::new(window, cx));

        subscriptions.push(cx.subscribe_in(
            &language_select,
            window,
            |this, _, event: &SelectEvent<Vec<LanguageChoice>>, window, cx| {
                if let SelectEvent::Confirm(Some(lang)) = event {
                    this.language = *lang;
                    this.sync_proxy_select_items(window, cx);
                    cx.notify();
                }
            },
        ));

        // Live linkage: editing HTTP proxy host/port updates built-in ProxyTap Local Proxy immediately.
        for input in [&http_host_input, &http_port_input] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                |this, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
                        this.sync_proxy_select_items(window, cx);
                        cx.notify();
                    }
                },
            ));
        }

        Self {
            language_select,
            launch_at_login: false,
            log_dir_input,
            log_max_mb_input,
            http_host_input,
            http_port_input,
            pac_port_input,
            gfwlist_url_input,
            log_size_bytes: 0,
            pac_last_updated: None,
            pac_rule_count: 0,
            cleared_hint: false,
        }
    }
}

impl PrefsView {
    pub(super) fn live_builtin_endpoint(&self, cx: &App) -> (String, u16) {
        let raw_host = self
            .general
            .http_host_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let host = if raw_host.is_empty() {
            "127.0.0.1".to_string()
        } else {
            effective_connect_host(&raw_host).to_string()
        };
        let port = self
            .general
            .http_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .unwrap_or(1087);
        (host, port)
    }

    pub(super) fn live_builtin_endpoint_display(&self, cx: &App) -> String {
        let (host, port) = self.live_builtin_endpoint(cx);
        proxytap_mitm::net_match::format_host_port(&host, port)
    }

    pub(super) fn render_general_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let size_text = if self.general.cleared_hint {
            t!(lang, "prefs.general.log_cleared").to_string()
        } else {
            let human = format_byte_size(self.general.log_size_bytes);
            tf!(lang, "prefs.general.log_size", size = human)
        };
        let prompt_title = t!(lang, "prefs.general.choose_log_folder");

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-general-scroll")
            .child(
                div().w_full().flex().justify_center().px_6().py_6().child(
                    div()
                        .w_full()
                        .max_w(px(620.))
                        .flex()
                        .flex_col()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.foreground)
                                        .child(t!(lang, "prefs.general.title")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "prefs.general.desc")),
                                ),
                        )
                        .child(
                            div()
                                .p_5()
                                .rounded(px(12.))
                                .border_1()
                                .border_color(soft_border(is_dark))
                                .bg(section_card_bg(is_dark))
                                .flex()
                                .flex_col()
                                .gap_3p5()
                                .child(aligned_row(
                                    t!(lang, "prefs.general.language"),
                                    theme,
                                    div()
                                        .flex()
                                        .flex_1()
                                        .items_center()
                                        .gap_3()
                                        .child(div().w(px(156.)).child(
                                            Select::new(&self.general.language_select).small(),
                                        ))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w(px(0.))
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(t!(lang, "prefs.general.language_hint")),
                                        ),
                                ))
                                .child(div().h(px(1.)).bg(soft_border(is_dark)))
                                .child(aligned_row(
                                    t!(lang, "prefs.general.startup"),
                                    theme,
                                    Checkbox::new("launch-at-login")
                                        .small()
                                        .checked(self.general.launch_at_login)
                                        .label(t!(lang, "prefs.general.launch_at_login"))
                                        .on_click(cx.listener(
                                            |this, checked: &bool, _window, cx| {
                                                this.general.launch_at_login = *checked;
                                                cx.notify();
                                            },
                                        )),
                                ))
                                .child(div().h(px(1.)).bg(soft_border(is_dark)))
                                .child(aligned_row(
                                    t!(lang, "prefs.general.log_folder"),
                                    theme,
                                    div()
                                        .flex()
                                        .flex_1()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .id("prefs-general-log-dir-tip")
                                                .flex_1()
                                                .input_value_tooltip(
                                                    &self.general.log_dir_input,
                                                    true,
                                                )
                                                .child(
                                                    Input::new(&self.general.log_dir_input).small(),
                                                ),
                                        )
                                        .child(
                                            Button::new("choose-log-dir")
                                                .small()
                                                .min_w(px(64.))
                                                .label(t!(lang, "prefs.general.choose_button"))
                                                .on_click(cx.listener(
                                                    move |_this, _, window, cx| {
                                                        let receiver = cx.prompt_for_paths(
                                                            PathPromptOptions {
                                                                files: false,
                                                                directories: true,
                                                                multiple: false,
                                                                prompt: Some(prompt_title.into()),
                                                            },
                                                        );
                                                        cx.spawn_in(
                                                            window,
                                                            async move |weak, cx| {
                                                                let res = receiver.await;
                                                                let _ = weak.update_in(
                                                                    cx,
                                                                    |this, window, cx| {
                                                                        if let Ok(Ok(Some(paths))) =
                                                                            res
                                                                            && let Some(dir) = paths
                                                                                .into_iter()
                                                                                .next()
                                                                        {
                                                                            let dir_str = dir
                                                                                .display()
                                                                                .to_string();
                                                                            this.general
                                                                                .log_dir_input
                                                                                .update(
                                                                                    cx,
                                                                                    |s, cx| {
                                                                                        s.set_value(
                                                                                            dir_str,
                                                                                            window,
                                                                                            cx,
                                                                                        )
                                                                                    },
                                                                                );
                                                                            cx.notify();
                                                                        }
                                                                        restore_window_focus(
                                                                            window, cx,
                                                                        );
                                                                    },
                                                                );
                                                            },
                                                        )
                                                        .detach();
                                                    },
                                                )),
                                        )
                                        .child(
                                            Button::new("clear-log-btn")
                                                .small()
                                                .min_w(px(56.))
                                                .label(t!(lang, "prefs.general.clear_button"))
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    let ctrl = Arc::clone(&this.controller);
                                                    let lang = this.language;
                                                    cx.spawn_in(window, async move |weak, cx| {
                                                        let res = cx
                                                            .background_executor()
                                                            .spawn(async move { ctrl.clear_logs() })
                                                            .await;
                                                        let _ = weak.update_in(
                                                            cx,
                                                            |this, _window, cx| match res {
                                                                Ok(()) => {
                                                                    this.general.cleared_hint =
                                                                        true;
                                                                    this.general.log_size_bytes =
                                                                        this.controller
                                                                            .log_size_bytes();
                                                                    cx.notify();
                                                                }
                                                                Err(err) => {
                                                                    (this.on_saved)(
                                                                        Some(
                                                                            format_controller_error(
                                                                                lang, &err,
                                                                            ),
                                                                        ),
                                                                        true,
                                                                        cx,
                                                                    );
                                                                }
                                                            },
                                                        );
                                                    })
                                                    .detach();
                                                })),
                                        ),
                                ))
                                .child(aligned_row(
                                    t!(lang, "prefs.general.auto_clear"),
                                    theme,
                                    div()
                                        .flex()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .child(t!(
                                                            lang,
                                                            "prefs.general.auto_clear_over"
                                                        )),
                                                )
                                                .child(
                                                    div().w(px(64.)).child(
                                                        Input::new(&self.general.log_max_mb_input)
                                                            .small(),
                                                    ),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .child(t!(
                                                            lang,
                                                            "prefs.general.auto_clear_suffix"
                                                        )),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(size_text),
                                        ),
                                )),
                        ),
                ),
            )
            .into_any_element()
    }

    pub(super) fn render_http_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let linked_endpoint = self.live_builtin_endpoint_display(cx);
        let linked_sub = tf!(lang, "prefs.http.linked_sub", endpoint = linked_endpoint);

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-http-scroll")
            .child(
                div().w_full().flex().justify_center().px_6().py_6().child(
                    div()
                        .w_full()
                        .max_w(px(620.))
                        .flex()
                        .flex_col()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.foreground)
                                        .child(t!(lang, "prefs.http.title")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "prefs.http.desc")),
                                ),
                        )
                        .child(
                            div()
                                .p_5()
                                .rounded(px(12.))
                                .border_1()
                                .border_color(soft_border(is_dark))
                                .bg(section_card_bg(is_dark))
                                .flex()
                                .flex_col()
                                .gap_3()
                                .child(aligned_row(
                                    t!(lang, "prefs.http.listen_addr"),
                                    theme,
                                    div()
                                        .flex()
                                        .flex_1()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .id("prefs-http-host-tip")
                                                .flex_1()
                                                .input_value_tooltip(
                                                    &self.general.http_host_input,
                                                    true,
                                                )
                                                .child(
                                                    Input::new(&self.general.http_host_input)
                                                        .small(),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(":"),
                                        )
                                        .child(
                                            div()
                                                .id("prefs-http-port-tip")
                                                .w(px(90.))
                                                .input_value_tooltip(
                                                    &self.general.http_port_input,
                                                    true,
                                                )
                                                .child(
                                                    Input::new(&self.general.http_port_input)
                                                        .small(),
                                                ),
                                        ),
                                ))
                                .child(aligned_row(
                                    "",
                                    theme,
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "prefs.http.listen_addr_hint")),
                                )),
                        )
                        .child(
                            div()
                                .p_4()
                                .rounded(px(12.))
                                .border_1()
                                .border_color(soft_border(is_dark))
                                .bg(section_card_bg(is_dark))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_4()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme.foreground)
                                                .child(
                                                    Icon::new(gpui_kit::assets::IconName::Lock)
                                                        .size(px(12.))
                                                        .text_color(theme.muted_foreground),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w(px(0.))
                                                        .child(t!(lang, "prefs.http.linked_title")),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(linked_sub),
                                        ),
                                )
                                .child(
                                    div().flex_shrink_0().child(
                                        Button::new("prefs-http-jump-tp")
                                            .small()
                                            .label(t!(lang, "prefs.http.open_transparent"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.jump_to_transparent_server(
                                                    ServerSelection::BuiltinLocal,
                                                    window,
                                                    cx,
                                                );
                                            })),
                                    ),
                                ),
                        ),
                ),
            )
            .into_any_element()
    }

    pub(super) fn render_pac_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let last_updated_text = match &self.general.pac_last_updated {
            Some(ts) => tf!(
                lang,
                "prefs.pac.updated_with_time",
                ts = ts,
                count = self.general.pac_rule_count
            ),
            None => tf!(
                lang,
                "prefs.pac.updated_bundled",
                count = self.general.pac_rule_count
            ),
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-pac-scroll")
            .child(
                div().w_full().flex().justify_center().px_6().py_6().child(
                    div()
                        .w_full()
                        .max_w(px(620.))
                        .flex()
                        .flex_col()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.foreground)
                                        .child(t!(lang, "prefs.pac.title")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "prefs.pac.desc")),
                                ),
                        )
                        .child(
                            div()
                                .p_5()
                                .rounded(px(12.))
                                .border_1()
                                .border_color(soft_border(is_dark))
                                .bg(section_card_bg(is_dark))
                                .flex()
                                .flex_col()
                                .gap_3p5()
                                .child(aligned_row(
                                    t!(lang, "prefs.pac.port"),
                                    theme,
                                    div()
                                        .id("prefs-pac-port-tip")
                                        .w(px(90.))
                                        .input_value_tooltip(&self.general.pac_port_input, true)
                                        .child(Input::new(&self.general.pac_port_input).small()),
                                ))
                                .child(div().h(px(1.)).bg(soft_border(is_dark)))
                                .child(aligned_row(
                                    t!(lang, "prefs.pac.gfwlist_url"),
                                    theme,
                                    div()
                                        .id("prefs-pac-gfwlist-url-tip")
                                        .flex_1()
                                        .input_value_tooltip(&self.general.gfwlist_url_input, true)
                                        .child(Input::new(&self.general.gfwlist_url_input).small()),
                                ))
                                .child(div().h(px(1.)).bg(soft_border(is_dark)))
                                .child(aligned_row(
                                    t!(lang, "prefs.pac.last_updated"),
                                    theme,
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(last_updated_text),
                                )),
                        )
                        .child(
                            div()
                                .p_4()
                                .rounded(px(12.))
                                .border_1()
                                .border_color(soft_border(is_dark))
                                .bg(section_card_bg(is_dark))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_4()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme.foreground)
                                                .child(
                                                    Icon::new(gpui_kit::assets::IconName::KeyRound)
                                                        .size(px(12.))
                                                        .text_color(theme.muted_foreground),
                                                )
                                                .child(div().flex_1().min_w(px(0.)).child(t!(
                                                    lang,
                                                    "prefs.pac.mitm_integration_title"
                                                ))),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(t!(lang, "prefs.pac.mitm_integration_desc")),
                                        ),
                                )
                                .child(
                                    div().flex_shrink_0().child(
                                        Button::new("prefs-pac-jump-mitm")
                                            .small()
                                            .label(t!(lang, "prefs.pac.open_mitm"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.select_tab(PrefsTab::Mitm, window, cx);
                                            })),
                                    ),
                                ),
                        ),
                ),
            )
            .into_any_element()
    }
}
