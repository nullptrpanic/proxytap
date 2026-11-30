use std::collections::HashMap;
use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{Select, SelectEvent, SelectItem, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName, IndexPath, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_core::pac::effective_connect_host;
use proxytap_mitm::{CaInfo, MitmConfig};
use proxytap_transparent::{TransparentAction, TransparentConfig, TransparentStatus};
use proxytap_tray::config::{AppLanguage, HttpConfig, PacConfig};

use crate::platform::{format_byte_size, show_hud_toast};

use super::i18n::{format_controller_error, tr};
use super::prefs_mitm::{MitmRuleDraft, MitmSubTab, RewriteActionInputs};
use super::prefs_transparent::{
    BUILTIN_SERVER_ID, ProxyChoice, ProxyServerDraft, RuleDraft, RuleSelection, ServerSelection,
    TransparentSubTab,
};
use super::tag_input::{commit_tag_tokens, extract_delimited_tokens};
use super::theme::{active_tab_bg, hover_tab_bg, section_card_bg, soft_border, success_color};
use super::window_shell::{close_window_deferred, restore_window_focus};
use super::{NoticeCallback, SharedController};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefsTab {
    General,
    Http,
    Pac,
    Transparent,
    Mitm,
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
    pub(super) controller: SharedController,
    pub(super) on_saved: NoticeCallback,
    pub(super) tab: PrefsTab,
    pub(super) language: AppLanguage,
    language_select: Entity<SelectState<Vec<LanguageChoice>>>,
    launch_at_login: bool,
    log_dir_input: Entity<InputState>,
    log_max_mb_input: Entity<InputState>,
    pub(super) http_host_input: Entity<InputState>,
    pub(super) http_port_input: Entity<InputState>,
    pac_port_input: Entity<InputState>,
    gfwlist_url_input: Entity<InputState>,
    log_size_bytes: u64,
    pac_last_updated: Option<String>,
    pac_rule_count: usize,
    cleared_hint: bool,
    saving: bool,

    // Transparent Proxy configuration state (Proxifier-style, decoupled from PAC/Global mode)
    pub(super) tp_sub_tab: TransparentSubTab,
    pub(super) tp_show_tester: bool,
    pub(super) tp_status: TransparentStatus,
    pub(super) tp_default_action: TransparentAction,
    pub(super) tp_default_proxy_id: Option<String>,
    pub(super) tp_servers: Vec<ProxyServerDraft>,
    pub(super) tp_rules: Vec<RuleDraft>,
    pub(super) tp_selected_rule: RuleSelection,
    pub(super) tp_selected_server: ServerSelection,
    pub(super) tp_search_input: Entity<InputState>,
    pub(super) tp_test_app_input: Entity<InputState>,
    pub(super) tp_test_host_input: Entity<InputState>,
    pub(super) tp_rule_name_input: Entity<InputState>,
    pub(super) tp_rule_apps_input: Entity<InputState>,
    pub(super) tp_rule_hosts_input: Entity<InputState>,
    pub(super) tp_rule_proxy_select: Entity<SelectState<Vec<ProxyChoice>>>,
    pub(super) tp_default_proxy_select: Entity<SelectState<Vec<ProxyChoice>>>,
    pub(super) tp_srv_name_input: Entity<InputState>,
    pub(super) tp_srv_host_input: Entity<InputState>,
    pub(super) tp_srv_port_input: Entity<InputState>,
    pub(super) tp_srv_user_input: Entity<InputState>,
    pub(super) tp_srv_pass_input: Entity<InputState>,
    pub(super) tp_syncing_inputs: bool,

    // Unified MITM configuration state (flat editable/deletable rules)
    pub(super) mitm_sub_tab: MitmSubTab,
    pub(super) mitm_enabled: bool,
    pub(super) mitm_show_tester: bool,
    pub(super) mitm_rules: Vec<MitmRuleDraft>,
    pub(super) mitm_selected_rule_id: Option<String>,
    pub(super) mitm_search_input: Entity<InputState>,
    pub(super) mitm_test_app_input: Entity<InputState>,
    pub(super) mitm_test_host_input: Entity<InputState>,
    pub(super) mitm_rule_name_input: Entity<InputState>,
    pub(super) mitm_rule_hosts_input: Entity<InputState>,
    pub(super) mitm_rule_apps_input: Entity<InputState>,
    pub(super) mitm_rewrite_inputs: HashMap<String, RewriteActionInputs>,
    pub(super) mitm_ca_info: Option<CaInfo>,
    pub(super) mitm_ca_busy: bool,
    pub(super) mitm_syncing_inputs: bool,

    _subscriptions: Vec<Subscription>,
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

        // Transparent proxy inputs & selects
        let tp_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "搜索规则名、应用、域名或 IP…",
                "Search rule, app, domain, or IP…",
            ))
        });
        let tp_test_app_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "应用名 / Bundle ID",
                "App / Bundle ID",
            ));
            s.set_value("Google Chrome", window, cx);
            s
        });
        let tp_test_host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "域名或 IP（如 1.2.3.4）",
                "Domain or IP (e.g. 1.2.3.4)",
            ));
            s.set_value("news.baidu.com", window, cx);
            s
        });
        let tp_rule_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "例如：百度直连",
                "e.g. Direct Baidu",
            ))
        });
        let tp_rule_apps_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "输入应用名或 Bundle ID，按回车添加（留空匹配全部）…",
                "Type app name or Bundle ID, press Enter (blank = all)…",
            ))
        });
        let tp_rule_hosts_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "输入 *.baidu.com / 1.1.1.1-2.2.2.2 / CIDR，按回车添加…",
                "Type *.baidu.com / 1.1.1.1-2.2.2.2 / CIDR, press Enter…",
            ))
        });
        let initial_choices = vec![ProxyChoice {
            id: BUILTIN_SERVER_ID.to_string(),
            title: SharedString::from(tr(
                initial_lang,
                "ProxyTap 本地代理 (127.0.0.1:1087) · 内置",
                "ProxyTap Local Proxy (127.0.0.1:1087) · Built-in",
            )),
        }];
        let tp_rule_proxy_select = cx.new(|cx| {
            SelectState::new(
                initial_choices.clone(),
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });
        let tp_default_proxy_select = cx.new(|cx| {
            SelectState::new(
                initial_choices,
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });

        let tp_srv_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "例如：公司 HTTP 代理",
                "e.g. Corp HTTP Proxy",
            ))
        });
        let tp_srv_host_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "127.0.0.1 或 proxy.corp.com",
                "127.0.0.1 or proxy.corp.com",
            ))
        });
        let tp_srv_port_input = cx.new(|cx| InputState::new(window, cx).placeholder("8080"));
        let tp_srv_user_input = cx.new(|cx| InputState::new(window, cx).placeholder("username"));
        let tp_srv_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("password")
                .masked(true)
        });

        // Unified MITM inputs
        let mitm_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "搜索中间人规则、域名或应用…",
                "Search MITM rule, host, or app…",
            ))
        });
        let mitm_test_app_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "应用名（可选）",
                "App (optional)",
            ));
            s.set_value("Google Chrome", window, cx);
            s
        });
        let mitm_test_host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "URL 或域名（支持 http:// / https://）",
                "URL or host (http:// or https://)",
            ));
            s.set_value("http://www.baidu.com", window, cx);
            s
        });
        let mitm_rule_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "例如：抓包调试测试环境",
                "e.g. Debug Staging API",
            ))
        });
        let mitm_rule_hosts_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "输入 *.example.com / 1.1.1.1-2.2.2.2 / CIDR，按回车添加…",
                "Type *.example.com / 1.1.1.1-2.2.2.2 / CIDR, press Enter…",
            ))
        });
        let mitm_rule_apps_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                initial_lang,
                "留空不限应用；输入应用名或 Bundle ID 后按回车添加…",
                "Blank = all apps; type app or Bundle ID and press Enter…",
            ))
        });

        let mut subscriptions = Vec::new();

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
                    if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                        this.sync_proxy_select_items(window, cx);
                        cx.notify();
                    }
                },
            ));
        }

        // Live search and rule tester inputs (both Transparent and MITM).
        for input in [
            &tp_search_input,
            &tp_test_app_input,
            &tp_test_host_input,
            &mitm_search_input,
            &mitm_test_app_input,
            &mitm_test_host_input,
        ] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                |this, _, event: &InputEvent, _window, cx| {
                    if matches!(event, InputEvent::Change)
                        && !this.tp_syncing_inputs
                        && !this.mitm_syncing_inputs
                    {
                        cx.notify();
                    }
                },
            ));
        }

        // Transparent custom rule name
        subscriptions.push(cx.subscribe_in(
            &tp_rule_name_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(rule) = this.selected_custom_rule_mut() {
                        rule.name = val;
                        cx.notify();
                    }
                }
            },
        ));

        // Transparent custom rule Applications Tag Input (Enter / Blur / delimiter -> chip cards)
        subscriptions.push(cx.subscribe_in(
            &tp_rule_apps_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if this.tp_syncing_inputs {
                    return;
                }
                match event {
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        let raw = input.read(cx).value().to_string();
                        if !raw.trim().is_empty() {
                            if let Some(rule) = this.selected_custom_rule_mut() {
                                commit_tag_tokens(&mut rule.apps, &raw);
                            }
                            this.tp_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value("", window, cx));
                            this.tp_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Change => {
                        let raw = input.read(cx).value().to_string();
                        if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                            if let Some(rule) = this.selected_custom_rule_mut() {
                                for tok in tokens {
                                    commit_tag_tokens(&mut rule.apps, &tok);
                                }
                            }
                            this.tp_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                            this.tp_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Focus => {
                        cx.notify();
                    }
                }
            },
        ));

        // Transparent custom rule Target Hosts Tag Input (Enter / Blur / delimiter -> chip cards)
        subscriptions.push(cx.subscribe_in(
            &tp_rule_hosts_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if this.tp_syncing_inputs {
                    return;
                }
                match event {
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        let raw = input.read(cx).value().to_string();
                        if !raw.trim().is_empty() {
                            if let Some(rule) = this.selected_custom_rule_mut() {
                                commit_tag_tokens(&mut rule.hosts, &raw);
                            }
                            this.tp_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value("", window, cx));
                            this.tp_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Change => {
                        let raw = input.read(cx).value().to_string();
                        if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                            if let Some(rule) = this.selected_custom_rule_mut() {
                                for tok in tokens {
                                    commit_tag_tokens(&mut rule.hosts, &tok);
                                }
                            }
                            this.tp_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                            this.tp_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Focus => {
                        cx.notify();
                    }
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &tp_rule_proxy_select,
            window,
            |this, _, event: &SelectEvent<Vec<ProxyChoice>>, _window, cx| {
                if this.tp_syncing_inputs {
                    return;
                }
                if let SelectEvent::Confirm(Some(id)) = event
                    && let Some(rule) = this.selected_custom_rule_mut()
                {
                    rule.proxy_id = if id == BUILTIN_SERVER_ID {
                        None
                    } else {
                        Some(id.clone())
                    };
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tp_default_proxy_select,
            window,
            |this, _, event: &SelectEvent<Vec<ProxyChoice>>, _window, cx| {
                if this.tp_syncing_inputs {
                    return;
                }
                if let SelectEvent::Confirm(Some(id)) = event {
                    this.tp_default_proxy_id = if id == BUILTIN_SERVER_ID {
                        None
                    } else {
                        Some(id.clone())
                    };
                    cx.notify();
                }
            },
        ));

        // Live custom proxy server editor inputs.
        subscriptions.push(cx.subscribe_in(
            &tp_srv_name_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.name = val;
                        this.sync_proxy_select_items(window, cx);
                        cx.notify();
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tp_srv_host_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.host = val;
                        this.sync_proxy_select_items(window, cx);
                        cx.notify();
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tp_srv_port_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.port_text = val;
                        this.sync_proxy_select_items(window, cx);
                        cx.notify();
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tp_srv_user_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.username = val;
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tp_srv_pass_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.password = val;
                    }
                }
            },
        ));

        // MITM rule name + Tag Inputs
        subscriptions.push(cx.subscribe_in(
            &mitm_rule_name_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.mitm_syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(rule) = this.selected_mitm_rule_mut() {
                        rule.name = val;
                        cx.notify();
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &mitm_rule_hosts_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if this.mitm_syncing_inputs {
                    return;
                }
                match event {
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        let raw = input.read(cx).value().to_string();
                        if !raw.trim().is_empty() {
                            if let Some(rule) = this.selected_mitm_rule_mut() {
                                commit_tag_tokens(&mut rule.hosts, &raw);
                            }
                            this.mitm_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value("", window, cx));
                            this.mitm_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Change => {
                        let raw = input.read(cx).value().to_string();
                        if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                            if let Some(rule) = this.selected_mitm_rule_mut() {
                                for tok in tokens {
                                    commit_tag_tokens(&mut rule.hosts, &tok);
                                }
                            }
                            this.mitm_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                            this.mitm_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Focus => {
                        cx.notify();
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &mitm_rule_apps_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if this.mitm_syncing_inputs {
                    return;
                }
                match event {
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        let raw = input.read(cx).value().to_string();
                        if !raw.trim().is_empty() {
                            if let Some(rule) = this.selected_mitm_rule_mut() {
                                commit_tag_tokens(&mut rule.apps, &raw);
                            }
                            this.mitm_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value("", window, cx));
                            this.mitm_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Change => {
                        let raw = input.read(cx).value().to_string();
                        if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                            if let Some(rule) = this.selected_mitm_rule_mut() {
                                for tok in tokens {
                                    commit_tag_tokens(&mut rule.apps, &tok);
                                }
                            }
                            this.mitm_syncing_inputs = true;
                            input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                            this.mitm_syncing_inputs = false;
                            cx.notify();
                        }
                    }
                    InputEvent::Focus => {
                        cx.notify();
                    }
                }
            },
        ));

        subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                this.refresh_mitm_ca_info_async(window, cx);
            }
        }));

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
            tp_sub_tab: TransparentSubTab::Rules,
            tp_show_tester: false,
            tp_status: TransparentStatus::Stopped,
            tp_default_action: TransparentAction::Proxy,
            tp_default_proxy_id: None,
            tp_servers: Vec::new(),
            tp_rules: Vec::new(),
            tp_selected_rule: RuleSelection::DefaultFallback,
            tp_selected_server: ServerSelection::BuiltinLocal,
            tp_search_input,
            tp_test_app_input,
            tp_test_host_input,
            tp_rule_name_input,
            tp_rule_apps_input,
            tp_rule_hosts_input,
            tp_rule_proxy_select,
            tp_default_proxy_select,
            tp_srv_name_input,
            tp_srv_host_input,
            tp_srv_port_input,
            tp_srv_user_input,
            tp_srv_pass_input,
            tp_syncing_inputs: false,
            mitm_sub_tab: MitmSubTab::Rules,
            mitm_enabled: false,
            mitm_show_tester: false,
            mitm_rules: Vec::new(),
            mitm_selected_rule_id: None,
            mitm_search_input,
            mitm_test_app_input,
            mitm_test_host_input,
            mitm_rule_name_input,
            mitm_rule_hosts_input,
            mitm_rule_apps_input,
            mitm_rewrite_inputs: HashMap::new(),
            mitm_ca_info: None,
            mitm_ca_busy: false,
            mitm_syncing_inputs: false,
            _subscriptions: subscriptions,
        };
        view.reload_from_controller(window, cx);
        view
    }

    pub fn select_tab(&mut self, tab: PrefsTab, window: &mut Window, cx: &mut Context<Self>) {
        self.tab = tab;
        self.refresh_cached_metadata();
        if tab == PrefsTab::Mitm {
            self.refresh_mitm_ca_info_async(window, cx);
        }
        cx.notify();
    }

    pub fn focus_mitm_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.tab = PrefsTab::Mitm;
        self.mitm_sub_tab = MitmSubTab::Ca;
        self.mitm_enabled = self.controller.config().mitm.enabled;
        self.refresh_cached_metadata();
        self.refresh_mitm_ca_info_async(window, cx);
        cx.notify();
    }

    pub fn sync_language(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg_lang = self.controller.config().language;
        if self.language != cfg_lang {
            self.language = cfg_lang;
            self.language_select.update(cx, |s, cx| {
                s.set_selected_index(Some(language_index(cfg_lang)), window, cx);
            });
            self.sync_proxy_select_items(window, cx);
        }
        self.refresh_cached_metadata();
        cx.notify();
    }

    fn refresh_cached_metadata(&mut self) {
        let cfg = self.controller.config();
        let tray_snap = self.controller.tray_snapshot();
        self.log_size_bytes = self.controller.log_size_bytes();
        self.pac_last_updated = cfg.pac.last_updated;
        self.pac_rule_count = cfg.pac.rule_count;
        self.tp_status = tray_snap.transparent_status;
        self.mitm_enabled = cfg.mitm.enabled;
    }

    pub(super) fn live_builtin_endpoint(&self, cx: &App) -> (String, u16) {
        let raw_host = self.http_host_input.read(cx).value().trim().to_string();
        let host = if raw_host.is_empty() {
            "127.0.0.1".to_string()
        } else {
            effective_connect_host(&raw_host).to_string()
        };
        let port = self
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
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    pub fn reload_from_controller(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg = self.controller.config();
        let tray_snap = self.controller.tray_snapshot();
        self.language = cfg.language;
        self.launch_at_login = cfg.launch_at_login;
        self.log_size_bytes = self.controller.log_size_bytes();
        self.pac_last_updated = cfg.pac.last_updated;
        self.pac_rule_count = cfg.pac.rule_count;
        self.tp_status = tray_snap.transparent_status;
        self.cleared_hint = false;
        self.saving = false;

        self.tp_syncing_inputs = true;
        self.mitm_syncing_inputs = true;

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

        self.load_transparent_from_config(cfg.transparent, window, cx);
        self.load_mitm_from_config(cfg.mitm, window, cx);

        self.tp_syncing_inputs = false;
        self.mitm_syncing_inputs = false;

        self.refresh_mitm_ca_info_async(window, cx);
        cx.notify();
    }

    /// Refreshes read-only live runtime status when re-focusing an already-open Preferences
    /// window without wiping any unsaved form/rule drafts the user is currently editing.
    pub fn refresh_status_preserving_drafts(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cfg = self.controller.config();
        let tray_snap = self.controller.tray_snapshot();
        self.log_size_bytes = self.controller.log_size_bytes();
        self.pac_last_updated = cfg.pac.last_updated;
        self.pac_rule_count = cfg.pac.rule_count;
        self.tp_status = tray_snap.transparent_status;
        self.mitm_enabled = cfg.mitm.enabled;
        self.refresh_mitm_ca_info_async(window, cx);
        cx.notify();
    }

    fn load_transparent_from_config(
        &mut self,
        tp: TransparentConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.tp_default_action = tp.default_action;
        self.tp_default_proxy_id = tp.default_proxy_id;
        self.tp_servers = tp
            .proxies
            .into_iter()
            .map(ProxyServerDraft::from_model)
            .collect();
        self.tp_rules = tp.rules.into_iter().map(RuleDraft::from_model).collect();
        self.tp_selected_rule = self
            .tp_rules
            .first()
            .map(|r| RuleSelection::Custom(r.id.clone()))
            .unwrap_or(RuleSelection::DefaultFallback);
        self.tp_selected_server = ServerSelection::BuiltinLocal;
        self.sync_proxy_select_items(window, cx);
        self.load_selected_rule_into_inputs(window, cx);
        self.load_selected_server_into_inputs(window, cx);
    }

    fn load_mitm_from_config(
        &mut self,
        mitm: MitmConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mitm_enabled = mitm.enabled;
        self.mitm_rules = mitm
            .rules
            .into_iter()
            .map(MitmRuleDraft::from_model)
            .collect();
        self.mitm_selected_rule_id = self.mitm_rules.first().map(|r| r.id.clone());
        self.load_selected_mitm_rule_into_inputs(window, cx);
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.flush_selected_server_inputs(cx);
        self.flush_selected_mitm_rule_inputs(window, cx);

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
        if !proxytap_transparent::is_valid_proxy_host(&http_host) {
            (self.on_saved)(
                Some(
                    tr(
                        lang,
                        "HTTP 监听地址包含非法空白或控制字符",
                        "HTTP listen address contains invalid whitespace or control characters",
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

        // Validate Transparent Proxy servers & rules and MITM rules before persisting.
        let (proxies, rules) = match self.build_validated_transparent_payload(lang) {
            Ok(pair) => pair,
            Err(err_msg) => {
                (self.on_saved)(Some(err_msg), true, cx);
                return;
            }
        };
        let existing = self.controller.config();
        let mut mitm = match self.build_validated_mitm_payload(lang) {
            Ok(cfg) => cfg,
            Err(err_msg) => {
                (self.on_saved)(Some(err_msg), true, cx);
                return;
            }
        };
        // Master MITM enable/disable lives in Tray Menu & Traffic Dashboard; preserve live state on save.
        mitm.enabled = existing.mitm.enabled;

        let log_dir_raw = self.log_dir_input.read(cx).value().trim().to_string();
        let log_dir = (!log_dir_raw.is_empty()).then_some(log_dir_raw);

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
        let default_action = self.tp_default_action;
        let default_proxy_id = self.tp_default_proxy_id.clone();

        self.saving = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        let on_saved = self.on_saved.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    ctrl.save_all_preferences(
                        lang,
                        http,
                        pac,
                        log_dir,
                        log_max_mb,
                        launch_at_login,
                        default_action,
                        default_proxy_id,
                        proxies,
                        rules,
                        mitm,
                    )
                })
                .await;
            if weak
                .update_in(cx, |this, _window, cx| {
                    this.saving = false;
                    match res {
                        Ok(()) => {
                            (this.on_saved)(None, false, cx);
                            show_hud_toast(
                                tr(
                                    lang,
                                    "偏好设置已保存并生效",
                                    "Preferences saved and applied",
                                ),
                                cx,
                            );
                            cx.notify();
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

    fn render_general_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let size_text = if self.cleared_hint {
            tr(lang, "已清空", "Cleared").to_string()
        } else {
            let human = format_byte_size(self.log_size_bytes);
            match lang {
                AppLanguage::Zh => format!("当前占用 {human}"),
                AppLanguage::En => format!("Currently {human}"),
            }
        };
        let prompt_title = tr(lang, "选择日志目录", "Choose Log Folder");

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-general-scroll")
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_center()
                    .px_6()
                    .py_6()
                    .child(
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
                                            .child(tr(lang, "通用设置", "General Settings")),
                                    )
                            .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                                lang,
                                "控制 ProxyTap 界面语言、开机自启与本地日志管理。",
                                "Configure interface language, launch at login, and local logs.",
                            ))),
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
                                tr(lang, "语言", "Language"),
                                theme,
                                div()
                                    .flex()
                                    .flex_1()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .w(px(156.))
                                            .child(Select::new(&self.language_select).small()),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "保存后托盘与所有窗口即时生效",
                                                "Applies immediately on save",
                                            )),
                                    ),
                            ))
                            .child(div().h(px(1.)).bg(soft_border(is_dark)))
                            .child(aligned_row(
                                tr(lang, "启动", "Startup"),
                                theme,
                                Checkbox::new("launch-at-login")
                                    .small()
                                    .checked(self.launch_at_login)
                                    .label(tr(lang, "登录时自动启动", "Launch at login"))
                                    .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                        this.launch_at_login = *checked;
                                        cx.notify();
                                    })),
                            ))
                            .child(div().h(px(1.)).bg(soft_border(is_dark)))
                            .child(aligned_row(
                                tr(lang, "日志目录", "Log Folder"),
                                theme,
                                div()
                                    .flex()
                                    .flex_1()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .child(Input::new(&self.log_dir_input).small()),
                                    )
                                    .child(
                                        Button::new("choose-log-dir")
                                            .small()
                                            .min_w(px(64.))
                                            .label(tr(lang, "选择…", "Choose…"))
                                            .on_click(cx.listener(move |_this, _, window, cx| {
                                                let receiver =
                                                    cx.prompt_for_paths(PathPromptOptions {
                                                        files: false,
                                                        directories: true,
                                                        multiple: false,
                                                        prompt: Some(prompt_title.into()),
                                                    });
                                                cx.spawn_in(window, async move |weak, cx| {
                                                    let res = receiver.await;
                                                    let _ = weak.update_in(
                                                        cx,
                                                        |this, window, cx| {
                                                            if let Ok(Ok(Some(paths))) = res
                                                                && let Some(dir) =
                                                                    paths.into_iter().next()
                                                            {
                                                                let dir_str =
                                                                    dir.display().to_string();
                                                                this.log_dir_input.update(
                                                                    cx,
                                                                    |s, cx| {
                                                                        s.set_value(
                                                                            dir_str, window, cx,
                                                                        )
                                                                    },
                                                                );
                                                                cx.notify();
                                                            }
                                                            restore_window_focus(window, cx);
                                                        },
                                                    );
                                                })
                                                .detach();
                                            })),
                                    )
                                    .child(
                                        Button::new("clear-log-btn")
                                            .small()
                                            .min_w(px(56.))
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
                                                        weak.update_in(cx, |this, _window, cx| {
                                                            match res {
                                                                Ok(()) => {
                                                                    this.cleared_hint = true;
                                                                    this.log_size_bytes = this
                                                                        .controller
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
                                                            }
                                                        });
                                                })
                                                .detach();
                                            })),
                                    ),
                            ))
                            .child(aligned_row(
                                tr(lang, "自动清理", "Auto Clear"),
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
                                                    .child(tr(lang, "超过", "Over")),
                                            )
                                            .child(
                                                div().w(px(64.)).child(
                                                    Input::new(&self.log_max_mb_input).small(),
                                                ),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "MB 自动清空",
                                                        "MB auto-clear",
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

    fn render_http_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let linked_endpoint = self.live_builtin_endpoint_display(cx);
        let linked_sub = match lang {
            AppLanguage::Zh => {
                format!("当前内置上游地址：{linked_endpoint}，保存后透明代理扩展自动同步。")
            }
            AppLanguage::En => format!(
                "Built-in upstream endpoint: {linked_endpoint}. Automatically synced on save."
            ),
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-http-scroll")
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_center()
                    .px_6()
                    .py_6()
                    .child(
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
                                            .child(tr(lang, "本地 HTTP 代理", "Local HTTP Proxy")),
                                    )
                            .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                                lang,
                                "配置 ProxyTap 本地 HTTP / HTTPS (CONNECT) 代理监听地址与端口。",
                                "Configure the listen address and port of ProxyTap's local HTTP / HTTPS proxy.",
                            ))),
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
                                tr(lang, "监听地址", "Listen Address"),
                                theme,
                                div()
                                    .flex()
                                    .flex_1()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .child(Input::new(&self.http_host_input).small()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(":"),
                                    )
                                    .child(
                                        div()
                                            .w(px(90.))
                                            .child(Input::new(&self.http_port_input).small()),
                                    ),
                            ))
                            .child(aligned_row(
                                "",
                                theme,
                                div().text_xs().text_color(theme.muted_foreground).child(tr(
                                    lang,
                                    "改成 0.0.0.0 可让局域网其他设备使用。",
                                    "Use 0.0.0.0 to allow other devices on your LAN to connect.",
                                )),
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
                                                div().flex_1().min_w(px(0.)).child(tr(
                                                    lang,
                                                    "已自动联动「透明代理 → ProxyTap 本地代理」",
                                                    "Linked with Transparent Proxy → ProxyTap Local Proxy",
                                                )),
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
                                        .label(tr(lang, "查看透明代理", "Open Transparent"))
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

    fn render_pac_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let last_updated_text = match (lang, &self.pac_last_updated) {
            (AppLanguage::Zh, Some(ts)) => format!("{ts} · {} 条规则", self.pac_rule_count),
            (AppLanguage::Zh, None) => format!("内置规则 · {} 条规则", self.pac_rule_count),
            (AppLanguage::En, Some(ts)) => format!("{ts} · {} rules", self.pac_rule_count),
            (AppLanguage::En, None) => format!("Bundled rules · {} rules", self.pac_rule_count),
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-pac-scroll")
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_center()
                    .px_6()
                    .py_6()
                    .child(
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
                                            .child(tr(lang, "PAC 自动分流", "PAC Auto Proxy")),
                                    )
                            .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                                lang,
                                "本地 PAC 服务端口与 GFWList 更新源（用于系统代理 PAC 模式，自动叠加中间人规则）。",
                                "Local PAC port and GFWList source (for System Proxy PAC mode, with MITM rules integrated).",
                            ))),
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
                                tr(lang, "PAC 服务端口", "PAC Port"),
                                theme,
                                div()
                                    .w(px(90.))
                                    .child(Input::new(&self.pac_port_input).small()),
                            ))
                            .child(div().h(px(1.)).bg(soft_border(is_dark)))
                            .child(aligned_row(
                                tr(lang, "GFWList 地址", "GFWList URL"),
                                theme,
                                div()
                                    .flex_1()
                                    .child(Input::new(&self.gfwlist_url_input).small()),
                            ))
                            .child(div().h(px(1.)).bg(soft_border(is_dark)))
                            .child(aligned_row(
                                tr(lang, "上次更新", "Last Updated"),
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
                                            .child(
                                                div().flex_1().min_w(px(0.)).child(tr(
                                                    lang,
                                                    "中间人（MITM）规则联动",
                                                    "Unified MITM Rules Integration",
                                                )),
                                            ),
                                    )
                                    .child(div().text_xs().text_color(theme.muted_foreground).child(
                                        tr(
                                            lang,
                                            "开启中间人解密后，PAC 脚本会自动将命中的域名引流至本地 HTTP 代理进行解密处理。",
                                            "When MITM is enabled, generated proxy.pac automatically routes matched domains through the local proxy.",
                                        ),
                                    )),
                            )
                            .child(
                                div().flex_shrink_0().child(
                                    Button::new("prefs-pac-jump-mitm")
                                        .small()
                                        .label(tr(lang, "管理中间人", "Open MITM"))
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

impl Render for PrefsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let lang = self.language;
        let tp_running = matches!(self.tp_status, TransparentStatus::Running);
        let green = success_color(is_dark);

        let tabs: [(PrefsTab, Icon, &'static str, bool); 5] = [
            (
                PrefsTab::General,
                Icon::new(IconName::Settings),
                tr(lang, "通用", "General"),
                false,
            ),
            (
                PrefsTab::Http,
                Icon::new(IconName::Globe),
                tr(lang, "HTTP 代理", "HTTP Proxy"),
                false,
            ),
            (PrefsTab::Pac, Icon::new(IconName::FileText), "PAC", false),
            (
                PrefsTab::Transparent,
                Icon::new(gpui_kit::assets::IconName::ShieldCheck),
                tr(lang, "透明代理", "Transparent"),
                tp_running,
            ),
            (
                PrefsTab::Mitm,
                Icon::new(gpui_kit::assets::IconName::KeyRound),
                tr(lang, "中间人", "MITM"),
                self.mitm_enabled,
            ),
        ];

        let footer_hint = match self.tab {
            PrefsTab::Transparent => tr(
                lang,
                "点击「保存并生效」将实时热同步规则与代理服务器到透明代理扩展，无需重启。",
                "Save & Apply hot-syncs rules and proxy servers to the Transparent Proxy extension.",
            ),
            PrefsTab::Mitm => tr(
                lang,
                "点击「保存并生效」后中间人解密规则立即热更新生效，无需重启。",
                "Save & Apply hot-reloads MITM decryption rules immediately without restarting.",
            ),
            _ => tr(
                lang,
                "点击「保存并生效」立即应用所有偏好设置。",
                "Click Save & Apply to apply all preferences immediately.",
            ),
        };

        let content_el = match self.tab {
            PrefsTab::General => self.render_general_tab(lang, &theme, cx),
            PrefsTab::Http => self.render_http_tab(lang, &theme, cx),
            PrefsTab::Pac => self.render_pac_tab(lang, &theme, cx),
            PrefsTab::Transparent => self.render_transparent_tab(lang, &theme, window, cx),
            PrefsTab::Mitm => self.render_mitm_tab(lang, &theme, window, cx),
        };

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                // 5-tab macOS Sequoia Preferences icon + label toolbar (borderless elevated active pill)
                div()
                    .flex_shrink_0()
                    .flex()
                    .justify_center()
                    .gap_2()
                    .py_2()
                    .px_4()
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .children(tabs.into_iter().enumerate().map(
                        |(i, (tab, icon, title, show_dot))| {
                            let active = self.tab == tab;
                            div()
                                .id(("pref-tab", i))
                                .w(px(96.))
                                .py_1p5()
                                .rounded(px(8.))
                                .bg(if active {
                                    active_tab_bg(is_dark)
                                } else {
                                    gpui_kit::transparent_black()
                                })
                                .when(active, |el| el.shadow_xs())
                                .when(!active, |el| el.hover(|s| s.bg(hover_tab_bg(is_dark))))
                                .cursor_pointer()
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap_1()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.select_tab(tab, window, cx);
                                }))
                                .child(
                                    div()
                                        .relative()
                                        .child(icon.size(px(18.)).text_color(if active {
                                            theme.primary
                                        } else {
                                            theme.muted_foreground
                                        }))
                                        .when(show_dot, |el| {
                                            el.child(
                                                div()
                                                    .absolute()
                                                    .top(px(-1.))
                                                    .right(px(-5.))
                                                    .w(px(6.))
                                                    .h(px(6.))
                                                    .rounded_full()
                                                    .bg(green),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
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
                                        .child(title),
                                )
                        },
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(content_el),
            )
            .child(
                // Fixed bottom Preferences action footer
                div()
                    .flex_shrink_0()
                    .border_t_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .px_5()
                    .py_2p5()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(6.))
                                    .h(px(6.))
                                    .rounded_full()
                                    .flex_shrink_0()
                                    .bg(theme.primary),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .truncate()
                                    .child(footer_hint),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("prefs-cancel")
                                    .small()
                                    .min_w(px(76.))
                                    .label(tr(lang, "关闭", "Close"))
                                    .disabled(self.saving)
                                    .on_click(cx.listener(|_this, _, window, cx| {
                                        close_window_deferred(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("prefs-save")
                                    .small()
                                    .min_w(px(96.))
                                    .primary()
                                    .label(if self.saving {
                                        tr(lang, "保存中…", "Saving…")
                                    } else {
                                        tr(lang, "保存并生效", "Save & Apply")
                                    })
                                    .disabled(self.saving)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.save(window, cx);
                                    })),
                            ),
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
                .w(px(108.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(content)
}
