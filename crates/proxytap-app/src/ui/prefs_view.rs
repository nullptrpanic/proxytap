use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectItem, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName, IndexPath};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_tray::config::{AppLanguage, HttpConfig, PacConfig};

use crate::platform::format_byte_size;

use super::i18n::{format_controller_error, tr};
use super::theme::{active_tab_bg, hover_tab_bg};
use super::window_shell::close_window_deferred;
use super::{NoticeCallback, SharedController};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefsTab {
    General,
    Http,
    Pac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LanguageChoice {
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

fn language_choices() -> Vec<LanguageChoice> {
    vec![
        LanguageChoice {
            lang: AppLanguage::Zh,
            label: "简体中文",
        },
        LanguageChoice {
            lang: AppLanguage::En,
            label: "English",
        },
    ]
}

fn language_index(lang: AppLanguage) -> IndexPath {
    let row = match lang {
        AppLanguage::Zh => 0,
        AppLanguage::En => 1,
    };
    IndexPath::default().row(row)
}

pub struct PrefsView {
    controller: SharedController,
    on_saved: NoticeCallback,
    tab: PrefsTab,
    language: AppLanguage,
    language_select: Entity<SelectState<Vec<LanguageChoice>>>,
    launch_at_login: bool,
    log_dir_input: Entity<InputState>,
    log_max_mb_input: Entity<InputState>,
    http_host_input: Entity<InputState>,
    http_port_input: Entity<InputState>,
    pac_port_input: Entity<InputState>,
    gfwlist_url_input: Entity<InputState>,
    log_size_bytes: u64,
    pac_last_updated: Option<String>,
    pac_rule_count: usize,
    cleared_hint: bool,
    saving: bool,
    _language_sub: Subscription,
}

impl PrefsView {
    pub fn new(
        controller: SharedController,
        on_saved: NoticeCallback,
        initial_tab: PrefsTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_lang = controller.config().language;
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

        let language_sub = cx.subscribe_in(
            &language_select,
            window,
            |this, _, event: &SelectEvent<Vec<LanguageChoice>>, _window, cx| {
                if let SelectEvent::Confirm(Some(lang)) = event {
                    this.language = *lang;
                    cx.notify();
                }
            },
        );

        let mut view = Self {
            controller,
            on_saved,
            tab: initial_tab,
            language: initial_lang,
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
            saving: false,
            _language_sub: language_sub,
        };
        view.reload_from_controller(window, cx);
        view
    }

    pub fn select_tab(&mut self, tab: PrefsTab, cx: &mut Context<Self>) {
        self.tab = tab;
        self.refresh_cached_metadata();
        cx.notify();
    }

    fn refresh_cached_metadata(&mut self) {
        let cfg = self.controller.config();
        self.log_size_bytes = self.controller.log_size_bytes();
        self.pac_last_updated = cfg.pac.last_updated;
        self.pac_rule_count = cfg.pac.rule_count;
    }

    pub fn reload_from_controller(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg = self.controller.config();
        self.language = cfg.language;
        self.launch_at_login = cfg.launch_at_login;
        self.log_size_bytes = self.controller.log_size_bytes();
        self.pac_last_updated = cfg.pac.last_updated;
        self.pac_rule_count = cfg.pac.rule_count;
        self.cleared_hint = false;
        self.saving = false;

        self.language_select.update(cx, |s, cx| {
            s.set_selected_index(Some(language_index(cfg.language)), window, cx);
        });
        self.log_dir_input.update(cx, |s, cx| {
            s.set_value(cfg.log_dir.unwrap_or_default(), window, cx)
        });
        self.log_max_mb_input.update(cx, |s, cx| {
            s.set_value(cfg.log_max_size_mb.to_string(), window, cx)
        });
        self.http_host_input
            .update(cx, |s, cx| s.set_value(cfg.http.listen_addr, window, cx));
        self.http_port_input.update(cx, |s, cx| {
            s.set_value(cfg.http.port.to_string(), window, cx)
        });
        self.pac_port_input.update(cx, |s, cx| {
            s.set_value(cfg.pac.port.to_string(), window, cx)
        });
        self.gfwlist_url_input
            .update(cx, |s, cx| s.set_value(cfg.pac.gfwlist_url, window, cx));
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let lang = self.language;

        let http_host = self.http_host_input.read(cx).value().trim().to_string();
        if http_host.is_empty() {
            (self.on_saved)(
                Some(
                    tr(
                        lang,
                        "HTTP 监听地址不能为空",
                        "HTTP listen address cannot be empty",
                    )
                    .to_string(),
                ),
                true,
                cx,
            );
            return;
        }
        let Ok(http_port) = self.http_port_input.read(cx).value().trim().parse::<u16>() else {
            (self.on_saved)(
                Some(tr(lang, "HTTP 端口无效", "Invalid HTTP port").to_string()),
                true,
                cx,
            );
            return;
        };
        if http_port == 0 {
            (self.on_saved)(
                Some(tr(lang, "HTTP 端口不能为 0", "HTTP port cannot be 0").to_string()),
                true,
                cx,
            );
            return;
        }
        let Ok(pac_port) = self.pac_port_input.read(cx).value().trim().parse::<u16>() else {
            (self.on_saved)(
                Some(tr(lang, "PAC 端口无效", "Invalid PAC port").to_string()),
                true,
                cx,
            );
            return;
        };
        if pac_port == 0 {
            (self.on_saved)(
                Some(tr(lang, "PAC 端口不能为 0", "PAC port cannot be 0").to_string()),
                true,
                cx,
            );
            return;
        }
        if http_port == pac_port {
            (self.on_saved)(
                Some(
                    tr(
                        lang,
                        "HTTP 代理端口与 PAC 服务端口不能相同",
                        "HTTP proxy port and PAC server port cannot be the same",
                    )
                    .to_string(),
                ),
                true,
                cx,
            );
            return;
        }
        let Ok(log_max_mb) = self.log_max_mb_input.read(cx).value().trim().parse::<u64>() else {
            (self.on_saved)(
                Some(
                    tr(
                        lang,
                        "自动清理大小必须是非负整数（MB，0 表示不限制）",
                        "Auto-clear size must be a non-negative integer in MB (0 = unlimited)",
                    )
                    .to_string(),
                ),
                true,
                cx,
            );
            return;
        };

        let gfwlist_url = self.gfwlist_url_input.read(cx).value().trim().to_string();
        if gfwlist_url.is_empty() {
            (self.on_saved)(
                Some(tr(lang, "GFWList 地址不能为空", "GFWList URL cannot be empty").to_string()),
                true,
                cx,
            );
            return;
        }

        let log_dir_raw = self.log_dir_input.read(cx).value().trim().to_string();
        let log_dir = (!log_dir_raw.is_empty()).then_some(log_dir_raw);

        let existing = self.controller.config();
        let http = HttpConfig {
            listen_addr: http_host,
            port: http_port,
        };
        let pac = PacConfig {
            port: pac_port,
            gfwlist_url,
            last_updated: existing.pac.last_updated,
            rule_count: existing.pac.rule_count,
        };
        let launch_at_login = self.launch_at_login;

        self.saving = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        let on_saved = self.on_saved.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    ctrl.save_preferences(lang, http, pac, log_dir, log_max_mb, launch_at_login)
                })
                .await;
            if weak
                .update_in(cx, |this, window, cx| {
                    this.saving = false;
                    match res {
                        Ok(()) => {
                            (this.on_saved)(None, false, cx);
                            close_window_deferred(window, cx);
                        }
                        Err(err) => {
                            (this.on_saved)(Some(format_controller_error(lang, &err)), true, cx);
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

impl Render for PrefsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let lang = self.language;

        let size_text = if self.cleared_hint {
            tr(lang, "已清空", "Cleared").to_string()
        } else {
            let human = format_byte_size(self.log_size_bytes);
            match lang {
                AppLanguage::Zh => format!("当前占用 {human}"),
                AppLanguage::En => format!("Currently {human}"),
            }
        };

        let last_updated_text = match (lang, &self.pac_last_updated) {
            (AppLanguage::Zh, Some(ts)) => format!("{ts} · {} 条规则", self.pac_rule_count),
            (AppLanguage::Zh, None) => format!("内置规则 · {} 条规则", self.pac_rule_count),
            (AppLanguage::En, Some(ts)) => format!("{ts} · {} rules", self.pac_rule_count),
            (AppLanguage::En, None) => format!("Bundled rules · {} rules", self.pac_rule_count),
        };

        let tabs = [
            (
                PrefsTab::General,
                IconName::Settings,
                tr(lang, "通用", "General"),
            ),
            (
                PrefsTab::Http,
                IconName::Globe,
                tr(lang, "HTTP 代理", "HTTP Proxy"),
            ),
            (PrefsTab::Pac, IconName::FileText, "PAC"),
        ];

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                // Compact 3-tab macOS Preferences icon + label strip
                div()
                    .flex()
                    .justify_center()
                    .gap_2p5()
                    .py_2p5()
                    .px_4()
                    .border_b_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .children(tabs.iter().enumerate().map(|(i, (tab, icon, title))| {
                        let active = self.tab == *tab;
                        let target = *tab;
                        let icon = icon.clone();
                        div()
                            .id(("pref-tab", i))
                            .w(px(108.))
                            .py_2()
                            .rounded(px(8.))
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
                            .cursor_pointer()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap_1()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.select_tab(target, cx);
                            }))
                            .child(Icon::new(icon).size(px(20.)).text_color(if active {
                                theme.primary
                            } else {
                                theme.muted_foreground
                            }))
                            .child(
                                div()
                                    .text_xs()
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
                                    .child(*title),
                            )
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .px_6()
                    .py_5()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .when(self.tab == PrefsTab::General, |el| {
                        let prompt_title = tr(lang, "选择日志目录", "Choose Log Folder");
                        el.child(aligned_row(
                            tr(lang, "语言", "Language"),
                            &theme,
                            div()
                                .flex()
                                .flex_1()
                                .items_center()
                                .gap_3()
                                .child(div().w(px(164.)).child(Select::new(&self.language_select)))
                                .child(div().text_xs().text_color(theme.muted_foreground).child(
                                    tr(
                                        lang,
                                        "保存后托盘与所有窗口即时生效",
                                        "Applies immediately on save",
                                    ),
                                )),
                        ))
                        .child(aligned_row(
                            tr(lang, "启动", "Startup"),
                            &theme,
                            Checkbox::new("launch-at-login")
                                .checked(self.launch_at_login)
                                .label(tr(lang, "登录时自动启动", "Launch at login"))
                                .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                    this.launch_at_login = *checked;
                                    cx.notify();
                                })),
                        ))
                        .child(aligned_row(
                            tr(lang, "日志目录", "Log Folder"),
                            &theme,
                            div()
                                .flex()
                                .flex_1()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().child(Input::new(&self.log_dir_input)))
                                .child(
                                    Button::new("choose-log-dir")
                                        .min_w(px(72.))
                                        .label(tr(lang, "选择…", "Choose…"))
                                        .on_click(cx.listener(move |_this, _, window, cx| {
                                            let receiver = cx.prompt_for_paths(PathPromptOptions {
                                                files: false,
                                                directories: true,
                                                multiple: false,
                                                prompt: Some(prompt_title.into()),
                                            });
                                            cx.spawn_in(window, async move |weak, cx| {
                                                if let Ok(Ok(Some(paths))) = receiver.await
                                                    && let Some(dir) = paths.into_iter().next()
                                                {
                                                    let dir_str = dir.display().to_string();
                                                    let _ =
                                                        weak.update_in(cx, |this, window, cx| {
                                                            this.log_dir_input.update(
                                                                cx,
                                                                |s, cx| {
                                                                    s.set_value(dir_str, window, cx)
                                                                },
                                                            );
                                                            cx.notify();
                                                        });
                                                }
                                            })
                                            .detach();
                                        })),
                                )
                                .child(
                                    Button::new("clear-log-btn")
                                        .min_w(px(64.))
                                        .label(tr(lang, "清理", "Clear"))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            let ctrl = Arc::clone(&this.controller);
                                            let lang = this.language;
                                            cx.spawn_in(window, async move |weak, cx| {
                                                let res = cx
                                                    .background_executor()
                                                    .spawn(async move { ctrl.clear_logs() })
                                                    .await;
                                                let _ =
                                                    weak.update_in(
                                                        cx,
                                                        |this, _window, cx| match res {
                                                            Ok(()) => {
                                                                this.cleared_hint = true;
                                                                this.log_size_bytes = this
                                                                    .controller
                                                                    .log_size_bytes();
                                                                cx.notify();
                                                            }
                                                            Err(err) => {
                                                                (this.on_saved)(
                                                                    Some(format_controller_error(
                                                                        lang, &err,
                                                                    )),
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
                            tr(lang, "自动清理", "Auto Clear"),
                            &theme,
                            div()
                                .flex()
                                .flex_1()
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
                                                .text_sm()
                                                .text_color(theme.muted_foreground)
                                                .child(tr(lang, "超过", "Over")),
                                        )
                                        .child(
                                            div()
                                                .w(px(68.))
                                                .child(Input::new(&self.log_max_mb_input)),
                                        )
                                        .child(
                                            div()
                                                .text_sm()
                                                .text_color(theme.muted_foreground)
                                                .child(tr(lang, "MB 自动清空", "MB auto-clear")),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(size_text),
                                ),
                        ))
                    })
                    .when(self.tab == PrefsTab::Http, |el| {
                        el.child(aligned_row(
                            tr(lang, "监听地址", "Listen Address"),
                            &theme,
                            div()
                                .flex()
                                .flex_1()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().child(Input::new(&self.http_host_input)))
                                .child(div().w(px(90.)).child(Input::new(&self.http_port_input))),
                        ))
                        .child(aligned_row(
                            "",
                            &theme,
                            div().text_xs().text_color(theme.muted_foreground).child(tr(
                                lang,
                                "改成 0.0.0.0 可让局域网其他设备使用。",
                                "Use 0.0.0.0 to allow other devices on your LAN to connect.",
                            )),
                        ))
                    })
                    .when(self.tab == PrefsTab::Pac, |el| {
                        el.child(aligned_row(
                            tr(lang, "PAC 服务端口", "PAC Port"),
                            &theme,
                            div().w(px(96.)).child(Input::new(&self.pac_port_input)),
                        ))
                        .child(aligned_row(
                            tr(lang, "GFWList 地址", "GFWList URL"),
                            &theme,
                            div().flex_1().child(Input::new(&self.gfwlist_url_input)),
                        ))
                        .child(aligned_row(
                            tr(lang, "上次更新", "Last Updated"),
                            &theme,
                            div()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child(last_updated_text),
                        ))
                    }),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_5()
                    .py_3()
                    .flex()
                    .justify_end()
                    .gap_2p5()
                    .child(
                        Button::new("prefs-reset")
                            .min_w(px(88.))
                            .label(tr(lang, "取消", "Cancel"))
                            .disabled(self.saving)
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("prefs-save")
                            .min_w(px(88.))
                            .primary()
                            .label(if self.saving {
                                tr(lang, "保存中…", "Saving…")
                            } else {
                                tr(lang, "确定", "OK")
                            })
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save(window, cx);
                            })),
                    ),
            )
    }
}

fn aligned_row(
    label: &'static str,
    theme: &gpui_kit::component::Theme,
    content: impl IntoElement,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3p5()
        .child(
            div()
                .w(px(114.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .text_sm()
                .text_color(theme.foreground)
                .child(label),
        )
        .child(content)
}
