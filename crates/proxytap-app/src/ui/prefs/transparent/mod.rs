mod rules;
mod servers;

use std::net::IpAddr;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::select::{SelectEvent, SelectItem, SelectState};
use gpui_kit::component::{Icon, IndexPath, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::{MitmFlowContext, evaluate_mitm};
use proxytap_transparent::{
    DetailedMatchResult, FlowContext, HostTokenKind, MatchDecision, RuleMatchOrigin,
    TransparentAction, TransparentConfig, TransparentProxyServer, TransparentRule,
    TransparentStatus, UdpPolicy, classify_host_token, classify_port_token, validate_app_token,
};
use proxytap_tray::config::AppLanguage;
use uuid::Uuid;

use crate::platform::show_hud_toast;

use super::super::tag_input::{
    chips_from_model_tokens, commit_port_tokens, commit_tag_tokens, host_token_error_detail,
    model_tokens_from_chips, port_token_error_detail,
};
use super::super::theme::{
    section_card_bg, segmented_active_bg, segmented_track_bg, soft_border, soft_pill_bg,
    success_color, warning_color,
};
use super::super::tooltip::HoverTooltipExt;
use super::widgets::count_chip;
use super::{PrefsTab, PrefsView, subscribe_port_tag_input, subscribe_tag_input};

pub const BUILTIN_SERVER_ID: &str = "local";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentSubTab {
    Rules,
    Servers,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSelection {
    BuiltinLoopback,
    Custom(String),
    DefaultFallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerSelection {
    BuiltinLocal,
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyChoice {
    pub id: String,
    pub title: SharedString,
}

impl SelectItem for ProxyChoice {
    type Value = String;

    fn title(&self) -> SharedString {
        self.title.clone()
    }

    fn value(&self) -> &Self::Value {
        &self.id
    }
}

#[derive(Debug, Clone)]
pub struct ProxyServerDraft {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port_text: String,
    pub auth_enabled: bool,
    pub username: String,
    pub password: String,
}

impl ProxyServerDraft {
    pub fn from_model(srv: TransparentProxyServer) -> Self {
        let username = srv.username.unwrap_or_default();
        let password = srv.password.unwrap_or_default();
        let auth_enabled = !username.is_empty() || !password.is_empty();
        Self {
            id: srv.id,
            name: srv.name,
            host: srv.host,
            port_text: srv.port.to_string(),
            auth_enabled,
            username,
            password,
        }
    }

    pub fn display_name(&self, lang: AppLanguage) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            t!(lang, "prefs.transparent.untitled_proxy").to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn endpoint_summary(&self, lang: AppLanguage) -> String {
        let host = self.host.trim();
        let port = self.port_text.trim();
        let host_disp = if host.is_empty() {
            t!(lang, "prefs.transparent.not_set")
        } else {
            host
        };
        let port_disp = if port.is_empty() { "?" } else { port };
        if host_disp.contains(':') && !host_disp.starts_with('[') {
            format!("[{host_disp}]:{port_disp}")
        } else {
            format!("{host_disp}:{port_disp}")
        }
    }

    pub fn to_preview_model(&self) -> TransparentProxyServer {
        TransparentProxyServer {
            id: self.id.clone(),
            name: self.name.trim().to_string(),
            host: self.host.trim().to_string(),
            port: self.port_text.trim().parse::<u16>().unwrap_or(0),
            username: self
                .auth_enabled
                .then(|| self.username.trim().to_string())
                .filter(|s| !s.is_empty()),
            password: self
                .auth_enabled
                .then(|| self.password.clone())
                .filter(|s| !s.is_empty()),
        }
    }

    pub fn to_validated_model(&self, lang: AppLanguage) -> Result<TransparentProxyServer, String> {
        let label = self.display_name(lang);
        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err(tf!(
                lang,
                "prefs.transparent.err.proxy_host_empty",
                label = label
            ));
        }
        if !proxytap_transparent::is_valid_proxy_host(&host) {
            return Err(tf!(
                lang,
                "prefs.transparent.err.proxy_host_invalid",
                label = label
            ));
        }
        let port = self
            .port_text
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| {
                tf!(
                    lang,
                    "prefs.transparent.err.proxy_port_invalid",
                    label = label
                )
            })?;
        Ok(TransparentProxyServer {
            id: self.id.clone(),
            name: label,
            host,
            port,
            username: self
                .auth_enabled
                .then(|| self.username.trim().to_string())
                .filter(|s| !s.is_empty()),
            password: self
                .auth_enabled
                .then(|| self.password.clone())
                .filter(|s| !s.is_empty()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct RuleDraft {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub apps: Vec<String>,
    pub hosts: Vec<String>,
    pub ports: Vec<String>,
    pub action: TransparentAction,
    pub proxy_id: Option<String>,
    pub udp_block: bool,
    pub udp_allow_ports: Vec<String>,
}

impl RuleDraft {
    pub fn from_model(rule: TransparentRule) -> Self {
        Self {
            id: rule.id,
            name: rule.name,
            enabled: rule.enabled,
            apps: chips_from_model_tokens(rule.apps),
            hosts: chips_from_model_tokens(rule.hosts),
            ports: rule.ports,
            action: rule.action,
            proxy_id: rule.proxy_id,
            udp_block: rule.udp.block,
            udp_allow_ports: rule
                .udp
                .allow_ports
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    pub fn display_name(&self, lang: AppLanguage) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            t!(lang, "prefs.transparent.untitled_rule").to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn to_model(&self, lang: AppLanguage) -> TransparentRule {
        TransparentRule {
            id: self.id.clone(),
            name: self.display_name(lang),
            enabled: self.enabled,
            apps: model_tokens_from_chips(&self.apps),
            hosts: model_tokens_from_chips(&self.hosts),
            ports: self.ports.clone(),
            action: self.action,
            proxy_id: if self.action == TransparentAction::Proxy {
                self.proxy_id.clone()
            } else {
                None
            },
            udp: UdpPolicy {
                block: self.udp_block,
                allow_ports: self
                    .udp_allow_ports
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            },
        }
    }
}

pub(super) struct TransparentPrefsState {
    pub(super) sub_tab: TransparentSubTab,
    pub(super) show_tester: bool,
    pub(super) status: TransparentStatus,
    pub(super) default_action: TransparentAction,
    pub(super) default_proxy_id: Option<String>,
    pub(super) default_udp_block: bool,
    pub(super) default_udp_allow_ports: Vec<String>,
    pub(super) servers: Vec<ProxyServerDraft>,
    pub(super) rules: Vec<RuleDraft>,
    pub(super) selected_rule: RuleSelection,
    pub(super) selected_server: ServerSelection,
    pub(super) search_input: Entity<InputState>,
    pub(super) test_app_input: Entity<InputState>,
    pub(super) test_host_input: Entity<InputState>,
    pub(super) rule_name_input: Entity<InputState>,
    pub(super) rule_apps_input: Entity<InputState>,
    pub(super) rule_hosts_input: Entity<InputState>,
    pub(super) rule_udp_ports_input: Entity<InputState>,
    pub(super) default_udp_ports_input: Entity<InputState>,
    pub(super) rule_proxy_select: Entity<SelectState<Vec<ProxyChoice>>>,
    pub(super) default_proxy_select: Entity<SelectState<Vec<ProxyChoice>>>,
    pub(super) srv_name_input: Entity<InputState>,
    pub(super) srv_host_input: Entity<InputState>,
    pub(super) srv_port_input: Entity<InputState>,
    pub(super) srv_user_input: Entity<InputState>,
    pub(super) srv_pass_input: Entity<InputState>,
    pub(super) syncing_inputs: bool,
}

impl TransparentPrefsState {
    pub(super) fn new(
        initial_lang: AppLanguage,
        subscriptions: &mut Vec<Subscription>,
        window: &mut Window,
        cx: &mut Context<PrefsView>,
    ) -> Self {
        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.search"))
        });
        let test_app_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.test_app"));
            s.set_value("Google Chrome", window, cx);
            s
        });
        let test_host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.test_host"));
            s.set_value("news.baidu.com", window, cx);
            s
        });
        let rule_name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.rule_name"))
        });
        let rule_apps_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.rule_apps"))
        });
        let rule_hosts_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.rule_hosts"))
        });
        let rule_udp_ports_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t!(
                initial_lang,
                "prefs.transparent.placeholder.udp_allow_ports"
            ))
        });
        let default_udp_ports_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t!(
                initial_lang,
                "prefs.transparent.placeholder.udp_allow_ports"
            ))
        });
        let initial_choices = vec![ProxyChoice {
            id: BUILTIN_SERVER_ID.to_string(),
            title: SharedString::from(t!(initial_lang, "prefs.transparent.builtin_default_choice")),
        }];
        let rule_proxy_select = cx.new(|cx| {
            SelectState::new(
                initial_choices.clone(),
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });
        let default_proxy_select = cx.new(|cx| {
            SelectState::new(
                initial_choices,
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });
        let srv_name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.proxy_name"))
        });
        let srv_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.transparent.placeholder.proxy_host"))
        });
        let srv_port_input = cx.new(|cx| InputState::new(window, cx).placeholder("8080"));
        let srv_user_input = cx.new(|cx| InputState::new(window, cx).placeholder("username"));
        let srv_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("password")
                .masked(true)
        });

        for input in [&search_input, &test_app_input, &test_host_input] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                |this, _, event: &InputEvent, _window, cx| {
                    if matches!(event, InputEvent::Change)
                        && !this.tp.syncing_inputs
                        && !this.mitm.syncing_inputs
                    {
                        cx.notify();
                    }
                },
            ));
        }

        subscriptions.push(cx.subscribe_in(
            &rule_name_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(rule) = this.selected_custom_rule_mut() {
                        rule.name = val;
                        cx.notify();
                    }
                }
            },
        ));

        subscriptions.push(subscribe_tag_input(
            &rule_apps_input,
            window,
            cx,
            |this| this.tp.syncing_inputs,
            |this, v| this.tp.syncing_inputs = v,
            |this| this.selected_custom_rule_mut().map(|r| &mut r.apps),
        ));
        subscriptions.push(subscribe_tag_input(
            &rule_hosts_input,
            window,
            cx,
            |this| this.tp.syncing_inputs,
            |this, v| this.tp.syncing_inputs = v,
            |this| this.selected_custom_rule_mut().map(|r| &mut r.hosts),
        ));
        subscriptions.push(subscribe_port_tag_input(
            &rule_udp_ports_input,
            window,
            cx,
            |this| this.tp.syncing_inputs,
            |this, v| this.tp.syncing_inputs = v,
            |this| {
                this.selected_custom_rule_mut()
                    .map(|r| &mut r.udp_allow_ports)
            },
        ));
        subscriptions.push(subscribe_port_tag_input(
            &default_udp_ports_input,
            window,
            cx,
            |this| this.tp.syncing_inputs,
            |this, v| this.tp.syncing_inputs = v,
            |this| Some(&mut this.tp.default_udp_allow_ports),
        ));

        subscriptions.push(cx.subscribe_in(
            &rule_proxy_select,
            window,
            |this, _, event: &SelectEvent<Vec<ProxyChoice>>, _window, cx| {
                if this.tp.syncing_inputs {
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
            &default_proxy_select,
            window,
            |this, _, event: &SelectEvent<Vec<ProxyChoice>>, _window, cx| {
                if this.tp.syncing_inputs {
                    return;
                }
                if let SelectEvent::Confirm(Some(id)) = event {
                    this.tp.default_proxy_id = if id == BUILTIN_SERVER_ID {
                        None
                    } else {
                        Some(id.clone())
                    };
                    cx.notify();
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &srv_name_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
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
            &srv_host_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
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
            &srv_port_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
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
            &srv_user_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.username = val;
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &srv_pass_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) && !this.tp.syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(srv) = this.selected_custom_server_mut() {
                        srv.password = val;
                    }
                }
            },
        ));

        Self {
            sub_tab: TransparentSubTab::Rules,
            show_tester: false,
            status: TransparentStatus::Stopped,
            default_action: TransparentAction::Proxy,
            default_proxy_id: None,
            default_udp_block: false,
            default_udp_allow_ports: Vec::new(),
            servers: Vec::new(),
            rules: Vec::new(),
            selected_rule: RuleSelection::DefaultFallback,
            selected_server: ServerSelection::BuiltinLocal,
            search_input,
            test_app_input,
            test_host_input,
            rule_name_input,
            rule_apps_input,
            rule_hosts_input,
            rule_udp_ports_input,
            default_udp_ports_input,
            rule_proxy_select,
            default_proxy_select,
            srv_name_input,
            srv_host_input,
            srv_port_input,
            srv_user_input,
            srv_pass_input,
            syncing_inputs: false,
        }
    }
}

impl PrefsView {
    pub(super) fn selected_custom_rule_index(&self) -> Option<usize> {
        match &self.tp.selected_rule {
            RuleSelection::Custom(id) => self.tp.rules.iter().position(|r| r.id == *id),
            _ => None,
        }
    }

    pub(super) fn selected_custom_rule_mut(&mut self) -> Option<&mut RuleDraft> {
        let idx = self.selected_custom_rule_index()?;
        self.tp.rules.get_mut(idx)
    }

    pub(super) fn selected_custom_server_index(&self) -> Option<usize> {
        match &self.tp.selected_server {
            ServerSelection::Custom(id) => self.tp.servers.iter().position(|s| s.id == *id),
            ServerSelection::BuiltinLocal => None,
        }
    }

    pub(super) fn selected_custom_server_mut(&mut self) -> Option<&mut ProxyServerDraft> {
        let idx = self.selected_custom_server_index()?;
        self.tp.servers.get_mut(idx)
    }

    pub(super) fn flush_selected_rule_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pending_name = self.tp.rule_name_input.read(cx).value().to_string();
        let pending_apps = self.tp.rule_apps_input.read(cx).value().to_string();
        let pending_hosts = self.tp.rule_hosts_input.read(cx).value().to_string();
        let pending_rule_udp_ports = self.tp.rule_udp_ports_input.read(cx).value().to_string();
        let pending_default_udp_ports =
            self.tp.default_udp_ports_input.read(cx).value().to_string();

        if let Some(idx) = self.selected_custom_rule_index()
            && let Some(rule) = self.tp.rules.get_mut(idx)
        {
            rule.name = pending_name;
            commit_tag_tokens(&mut rule.apps, &pending_apps);
            commit_tag_tokens(&mut rule.hosts, &pending_hosts);
            commit_port_tokens(&mut rule.udp_allow_ports, &pending_rule_udp_ports);
        }
        commit_port_tokens(
            &mut self.tp.default_udp_allow_ports,
            &pending_default_udp_ports,
        );

        let prev = self.tp.syncing_inputs;
        self.tp.syncing_inputs = true;
        if !pending_apps.is_empty() {
            self.tp
                .rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        if !pending_hosts.is_empty() {
            self.tp
                .rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        if !pending_rule_udp_ports.is_empty() {
            self.tp
                .rule_udp_ports_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        if !pending_default_udp_ports.is_empty() {
            self.tp
                .default_udp_ports_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.tp.syncing_inputs = prev;
    }

    pub(super) fn flush_selected_server_inputs(&mut self, cx: &App) {
        if let Some(idx) = self.selected_custom_server_index()
            && let Some(srv) = self.tp.servers.get_mut(idx)
        {
            srv.name = self.tp.srv_name_input.read(cx).value().to_string();
            srv.host = self.tp.srv_host_input.read(cx).value().to_string();
            srv.port_text = self.tp.srv_port_input.read(cx).value().to_string();
            srv.username = self.tp.srv_user_input.read(cx).value().to_string();
            srv.password = self.tp.srv_pass_input.read(cx).value().to_string();
        }
    }

    pub(super) fn build_proxy_choices(&self, cx: &App) -> Vec<ProxyChoice> {
        let lang = self.language;
        let builtin_ep = self.live_builtin_endpoint_display(cx);
        let builtin_title = tf!(
            lang,
            "prefs.transparent.builtin_choice",
            endpoint = builtin_ep
        );
        let mut choices = Vec::with_capacity(1 + self.tp.servers.len());
        choices.push(ProxyChoice {
            id: BUILTIN_SERVER_ID.to_string(),
            title: SharedString::from(builtin_title),
        });
        for srv in &self.tp.servers {
            let title = format!(
                "{} ({})",
                srv.display_name(lang),
                srv.endpoint_summary(lang)
            );
            choices.push(ProxyChoice {
                id: srv.id.clone(),
                title: SharedString::from(title),
            });
        }
        choices
    }

    fn proxy_choice_index(&self, proxy_id: Option<&str>) -> IndexPath {
        if let Some(id) = proxy_id
            && id != BUILTIN_SERVER_ID
            && let Some(pos) = self.tp.servers.iter().position(|s| s.id == id)
        {
            return IndexPath::default().row(pos + 1);
        }
        IndexPath::default().row(0)
    }

    pub(super) fn sync_proxy_select_items(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prev = self.tp.syncing_inputs;
        self.tp.syncing_inputs = true;

        let choices = self.build_proxy_choices(cx);
        let def_ix = self.proxy_choice_index(self.tp.default_proxy_id.as_deref());
        let rule_proxy_id = self
            .selected_custom_rule_index()
            .and_then(|i| self.tp.rules.get(i))
            .and_then(|r| r.proxy_id.clone());
        let rule_ix = self.proxy_choice_index(rule_proxy_id.as_deref());

        self.tp.default_proxy_select.update(cx, |sel, cx| {
            sel.set_items(choices.clone(), window, cx);
            sel.set_selected_index(Some(def_ix), window, cx);
        });
        self.tp.rule_proxy_select.update(cx, |sel, cx| {
            sel.set_items(choices, window, cx);
            sel.set_selected_index(Some(rule_ix), window, cx);
        });

        self.tp.syncing_inputs = prev;
    }

    pub(super) fn load_selected_rule_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.tp.syncing_inputs;
        self.tp.syncing_inputs = true;

        let current = self
            .selected_custom_rule_index()
            .and_then(|i| self.tp.rules.get(i))
            .cloned();
        if let Some(rule) = current {
            self.tp
                .rule_name_input
                .update(cx, |s, cx| s.set_value(rule.name, window, cx));
            self.tp
                .rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.tp
                .rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.tp
                .rule_udp_ports_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            let ix = self.proxy_choice_index(rule.proxy_id.as_deref());
            self.tp
                .rule_proxy_select
                .update(cx, |s, cx| s.set_selected_index(Some(ix), window, cx));
        }

        self.tp.syncing_inputs = prev;
    }

    pub(super) fn load_selected_server_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.tp.syncing_inputs;
        self.tp.syncing_inputs = true;

        let current = self
            .selected_custom_server_index()
            .and_then(|i| self.tp.servers.get(i))
            .cloned();
        if let Some(srv) = current {
            self.tp
                .srv_name_input
                .update(cx, |s, cx| s.set_value(srv.name, window, cx));
            self.tp
                .srv_host_input
                .update(cx, |s, cx| s.set_value(srv.host, window, cx));
            self.tp
                .srv_port_input
                .update(cx, |s, cx| s.set_value(srv.port_text, window, cx));
            self.tp
                .srv_user_input
                .update(cx, |s, cx| s.set_value(srv.username, window, cx));
            self.tp
                .srv_pass_input
                .update(cx, |s, cx| s.set_value(srv.password, window, cx));
        }

        self.tp.syncing_inputs = prev;
    }

    fn select_rule(&mut self, sel: RuleSelection, window: &mut Window, cx: &mut Context<Self>) {
        if self.tp.selected_rule == sel {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.tp.selected_rule = sel;
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn select_server(&mut self, sel: ServerSelection, window: &mut Window, cx: &mut Context<Self>) {
        if self.tp.selected_server == sel {
            return;
        }
        self.flush_selected_server_inputs(cx);
        self.tp.selected_server = sel;
        self.load_selected_server_into_inputs(window, cx);
        cx.notify();
    }

    pub(super) fn jump_to_transparent_server(
        &mut self,
        sel: ServerSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.flush_selected_rule_inputs(window, cx);
        self.flush_selected_server_inputs(cx);
        self.tab = PrefsTab::Transparent;
        self.tp.sub_tab = TransparentSubTab::Servers;
        self.tp.selected_server = sel;
        self.load_selected_server_into_inputs(window, cx);
        cx.notify();
    }

    fn add_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_rule_inputs(window, cx);
        let lang = self.language;
        let num = self.tp.rules.len() + 1;
        let id = format!("rule-{}", Uuid::new_v4());
        let name = tf!(lang, "prefs.transparent.new_rule_name", num = num);
        self.tp.rules.push(RuleDraft {
            id: id.clone(),
            name,
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*.example.com".to_string()],
            ports: Vec::new(),
            action: TransparentAction::Proxy,
            proxy_id: None,
            udp_block: false,
            udp_allow_ports: Vec::new(),
        });
        self.tp.selected_rule = RuleSelection::Custom(id);
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_rule_index() else {
            return;
        };
        self.tp.rules.remove(idx);
        self.tp.selected_rule = if self.tp.rules.is_empty() {
            RuleSelection::DefaultFallback
        } else {
            let next_idx = idx.min(self.tp.rules.len() - 1);
            RuleSelection::Custom(self.tp.rules[next_idx].id.clone())
        };
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn move_selected_rule(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_rule_index() else {
            return;
        };
        let target = idx as isize + delta;
        if target < 0 || target as usize >= self.tp.rules.len() {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.tp.rules.swap(idx, target as usize);
        cx.notify();
    }

    fn add_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_server_inputs(cx);
        let lang = self.language;
        let num = self.tp.servers.len() + 1;
        let id = format!("srv-{}", Uuid::new_v4());
        let name = tf!(lang, "prefs.transparent.new_proxy_name", num = num);
        self.tp.servers.push(ProxyServerDraft {
            id: id.clone(),
            name,
            host: "127.0.0.1".to_string(),
            port_text: "8080".to_string(),
            auth_enabled: false,
            username: String::new(),
            password: String::new(),
        });
        self.tp.selected_server = ServerSelection::Custom(id);
        self.sync_proxy_select_items(window, cx);
        self.load_selected_server_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_server_index() else {
            return;
        };
        let removed_id = self.tp.servers.remove(idx).id;
        for rule in &mut self.tp.rules {
            if rule.proxy_id.as_deref() == Some(removed_id.as_str()) {
                rule.proxy_id = None;
            }
        }
        if self.tp.default_proxy_id.as_deref() == Some(removed_id.as_str()) {
            self.tp.default_proxy_id = None;
        }
        self.tp.selected_server = if self.tp.servers.is_empty() {
            ServerSelection::BuiltinLocal
        } else {
            let next_idx = idx.min(self.tp.servers.len() - 1);
            ServerSelection::Custom(self.tp.servers[next_idx].id.clone())
        };
        self.sync_proxy_select_items(window, cx);
        self.load_selected_server_into_inputs(window, cx);
        show_hud_toast(
            t!(
                self.language,
                "prefs.transparent.toast.proxy_deleted_fallback"
            ),
            cx,
        );
        cx.notify();
    }

    fn server_display_name(&self, proxy_id: Option<&str>, lang: AppLanguage) -> String {
        if let Some(id) = proxy_id
            && id != BUILTIN_SERVER_ID
            && let Some(srv) = self.tp.servers.iter().find(|s| s.id == id)
        {
            return srv.display_name(lang);
        }
        t!(lang, "prefs.transparent.builtin_name").to_string()
    }

    fn server_ref_count(&self, server_id: Option<&str>) -> usize {
        let mut count = 0usize;
        for rule in &self.tp.rules {
            if rule.action == TransparentAction::Proxy {
                let effective = rule.proxy_id.as_deref().filter(|id| {
                    *id != BUILTIN_SERVER_ID && self.tp.servers.iter().any(|s| s.id == *id)
                });
                if effective == server_id {
                    count += 1;
                }
            }
        }
        if self.tp.default_action == TransparentAction::Proxy {
            let default_effective = self.tp.default_proxy_id.as_deref().filter(|id| {
                *id != BUILTIN_SERVER_ID && self.tp.servers.iter().any(|s| s.id == *id)
            });
            if default_effective == server_id {
                count += 1;
            }
        }
        count
    }

    pub(super) fn build_validated_transparent_payload(
        &self,
        lang: AppLanguage,
    ) -> Result<(UdpPolicy, Vec<TransparentProxyServer>, Vec<TransparentRule>), String> {
        let mut proxies = Vec::with_capacity(self.tp.servers.len());
        for srv in &self.tp.servers {
            proxies.push(srv.to_validated_model(lang)?);
        }

        if self.tp.default_udp_block {
            for port_tok in &self.tp.default_udp_allow_ports {
                if let Some(kind) = classify_port_token(port_tok)
                    && !kind.is_valid()
                {
                    let reason = port_token_error_detail(kind, lang);
                    return Err(tf!(
                        lang,
                        "prefs.transparent.err.default_udp_port_invalid",
                        token = port_tok,
                        reason = reason
                    ));
                }
            }
        }
        let default_udp = UdpPolicy {
            block: self.tp.default_udp_block,
            allow_ports: self
                .tp
                .default_udp_allow_ports
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        let mut rules = Vec::with_capacity(self.tp.rules.len());
        for (idx, rule) in self.tp.rules.iter().enumerate() {
            let label = rule.display_name(lang);
            for app_tok in &rule.apps {
                if let Err(err) = validate_app_token(app_tok) {
                    let reason = host_token_error_detail(HostTokenKind::Invalid(err), lang);
                    return Err(tf!(
                        lang,
                        "prefs.transparent.err.rule_app_invalid",
                        num = idx + 1,
                        label = label,
                        token = app_tok,
                        reason = reason
                    ));
                }
            }
            for host_tok in &rule.hosts {
                if let Some(kind) = classify_host_token(host_tok)
                    && !kind.is_valid()
                {
                    let reason = host_token_error_detail(kind, lang);
                    return Err(tf!(
                        lang,
                        "prefs.transparent.err.rule_host_invalid",
                        num = idx + 1,
                        label = label,
                        token = host_tok,
                        reason = reason
                    ));
                }
            }
            if rule.udp_block {
                for port_tok in &rule.udp_allow_ports {
                    if let Some(kind) = classify_port_token(port_tok)
                        && !kind.is_valid()
                    {
                        let reason = port_token_error_detail(kind, lang);
                        return Err(tf!(
                            lang,
                            "prefs.transparent.err.rule_udp_port_invalid",
                            num = idx + 1,
                            label = label,
                            token = port_tok,
                            reason = reason
                        ));
                    }
                }
            }
            rules.push(rule.to_model(lang));
        }

        Ok((default_udp, proxies, rules))
    }

    fn simulate_live_match(&self, cx: &App) -> (DetailedMatchResult, bool) {
        let lang = self.language;
        let local_endpoint = self.live_builtin_endpoint(cx);
        let mitm_cfg = self.build_preview_mitm_config(lang);
        let proxies: Vec<TransparentProxyServer> = self
            .tp
            .servers
            .iter()
            .map(ProxyServerDraft::to_preview_model)
            .collect();
        let rules: Vec<TransparentRule> = self.tp.rules.iter().map(|r| r.to_model(lang)).collect();

        let raw_app = self.tp.test_app_input.read(cx).value().trim().to_string();
        let mut app_identities = Vec::new();
        if !raw_app.is_empty() {
            app_identities.push(raw_app.clone());
            if let Some(stripped) = raw_app.strip_suffix(".app")
                && !stripped.is_empty()
            {
                app_identities.push(stripped.to_string());
            }
        }

        let raw_host = self.tp.test_host_input.read(cx).value().trim().to_string();
        let stripped_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&raw_host);
        let (hostname, remote_ip) = if raw_host.is_empty() {
            (Some("example.com".to_string()), None)
        } else if stripped_host.parse::<IpAddr>().is_ok() {
            (None, Some(stripped_host.to_string()))
        } else {
            (Some(raw_host), None)
        };

        let route_res = self.controller.simulate_transparent_rule(
            Some(local_endpoint),
            self.tp.default_action,
            self.tp.default_proxy_id.clone(),
            UdpPolicy {
                block: self.tp.default_udp_block,
                allow_ports: self.tp.default_udp_allow_ports.clone(),
            },
            proxies,
            rules,
            mitm_cfg.clone(),
            &FlowContext {
                pid: None,
                verified_self_component: false,
                app_identities: app_identities.clone(),
                hostname: hostname.clone(),
                remote_ip: remote_ip.clone(),
                remote_port: 443,
            },
        );
        let mitm_decrypt = !matches!(route_res.origin, RuleMatchOrigin::BuiltinLoopback)
            && !matches!(route_res.decision, MatchDecision::Block)
            && evaluate_mitm(
                &mitm_cfg,
                &MitmFlowContext {
                    pid: None,
                    verified_self_component: false,
                    app_identities,
                    hostname,
                    remote_ip,
                    enforce_app_filter: true,
                },
                0,
            )
            .decrypt;

        (route_res, mitm_decrypt)
    }

    pub(super) fn render_transparent_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let (status_dot, status_label) = match &self.tp.status {
            TransparentStatus::Running => (green, t!(lang, "prefs.transparent.status.running")),
            TransparentStatus::Starting => (amber, t!(lang, "prefs.transparent.status.starting")),
            TransparentStatus::NeedsApproval => {
                (amber, t!(lang, "prefs.transparent.status.needs_approval"))
            }
            TransparentStatus::NotInApplications => {
                (amber, t!(lang, "tray.badge.move_to_applications"))
            }
            TransparentStatus::NotInstalled => (
                theme.muted_foreground,
                t!(lang, "prefs.transparent.status.not_installed"),
            ),
            TransparentStatus::Stopped => (
                theme.muted_foreground,
                t!(lang, "prefs.transparent.status.stopped"),
            ),
            TransparentStatus::Error(_) => {
                (theme.danger, t!(lang, "prefs.transparent.status.error"))
            }
        };

        let is_rules = self.tp.sub_tab == TransparentSubTab::Rules;
        let sim_result = self.tp.show_tester.then(|| self.simulate_live_match(cx));
        let rules_total = self.tp.rules.len() + 2;
        let servers_total = self.tp.servers.len() + 1;

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_hidden()
            // Sub-header strip: Inset Segmented Control + Status Pill + Tester Toggle
            .child(
                div()
                    .flex_shrink_0()
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.background)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_0p5()
                            .p_0p5()
                            .rounded(px(8.))
                            .bg(segmented_track_bg(is_dark))
                            .child(
                                div()
                                    .id("tp-subtab-rules")
                                    .cursor_pointer()
                                    .px_3()
                                    .py_1()
                                    .rounded(px(6.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(if is_rules {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .bg(if is_rules {
                                        segmented_active_bg(is_dark)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .when(is_rules, |el| el.shadow_xs())
                                    .text_color(if is_rules {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.flush_selected_server_inputs(cx);
                                        this.tp.sub_tab = TransparentSubTab::Rules;
                                        cx.notify();
                                    }))
                                    .child(t!(lang, "prefs.transparent.subtab.rules"))
                                    .child(count_chip(rules_total, is_dark, theme)),
                            )
                            .child(
                                div()
                                    .id("tp-subtab-servers")
                                    .cursor_pointer()
                                    .px_3()
                                    .py_1()
                                    .rounded(px(6.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(if !is_rules {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .bg(if !is_rules {
                                        segmented_active_bg(is_dark)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .when(!is_rules, |el| el.shadow_xs())
                                    .text_color(if !is_rules {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.flush_selected_rule_inputs(window, cx);
                                        this.tp.sub_tab = TransparentSubTab::Servers;
                                        this.load_selected_server_into_inputs(window, cx);
                                        cx.notify();
                                    }))
                                    .child(t!(lang, "prefs.transparent.subtab.proxies"))
                                    .child(count_chip(servers_total, is_dark, theme)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .px_2p5()
                                    .py_1()
                                    .rounded_full()
                                    .bg(soft_pill_bg(is_dark))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .child(
                                        div().w(px(6.5)).h(px(6.5)).rounded_full().bg(status_dot),
                                    )
                                    .child(
                                        div()
                                            .text_color(theme.muted_foreground)
                                            .child(status_label),
                                    ),
                            )
                            .child(
                                div()
                                    .id("tp-toggle-tester")
                                    .cursor_pointer()
                                    .px_2p5()
                                    .py_1()
                                    .rounded(px(7.))
                                    .bg(if self.tp.show_tester {
                                        theme.primary.opacity(0.12)
                                    } else {
                                        soft_pill_bg(is_dark)
                                    })
                                    .hover(|s| s.bg(theme.primary.opacity(0.16)))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(if self.tp.show_tester {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if self.tp.show_tester {
                                        theme.primary
                                    } else {
                                        theme.foreground
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.tp.show_tester = !this.tp.show_tester;
                                        cx.notify();
                                    }))
                                    .child(Icon::new(LucideIcon::FlaskConical).size(px(12.5)))
                                    .child(t!(lang, "prefs.transparent.tester.title")),
                            ),
                    ),
            )
            // Collapsible Live Rule Matcher Bar (App + Host ONLY, NO Port!)
            .when_some(sim_result.as_ref(), |el, (res, mitm_decrypt)| {
                el.child(self.render_tester_bar(res, *mitm_decrypt, lang, theme))
            })
            // Active Sub-Tab Body
            .child(if is_rules {
                self.render_rules_view(sim_result.as_ref().map(|(r, _)| r), lang, theme, window, cx)
            } else {
                self.render_servers_view(lang, theme, cx)
            })
            .into_any_element()
    }

    fn render_tester_bar(
        &self,
        res: &DetailedMatchResult,
        mitm_decrypt: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let matched_name = match &res.origin {
            RuleMatchOrigin::BuiltinLoopback => {
                t!(lang, "prefs.transparent.builtin_rule_title").to_string()
            }
            RuleMatchOrigin::CustomRule { index, name, .. } => format!("#{} {name}", index + 1),
            RuleMatchOrigin::DefaultFallback => {
                t!(lang, "prefs.transparent.default_rule_short").to_string()
            }
            RuleMatchOrigin::ProxyInactive => {
                t!(lang, "prefs.transparent.master_switch_off").to_string()
            }
        };

        let (pill_color, pill_text) = match &res.decision {
            MatchDecision::Direct => (
                green,
                t!(lang, "prefs.transparent.action.direct").to_string(),
            ),
            MatchDecision::Block => (
                theme.danger,
                t!(lang, "prefs.transparent.action.block").to_string(),
            ),
            MatchDecision::Proxy(ep) => {
                let srv_name = if ep.is_local_builtin {
                    t!(lang, "prefs.transparent.builtin_name").to_string()
                } else {
                    ep.name.clone()
                };
                let label = tf!(
                    lang,
                    "prefs.transparent.tester.action_proxy",
                    name = srv_name,
                    addr = ep.display_address()
                );
                (theme.primary, label)
            }
        };

        let hit_label = tf!(
            lang,
            "prefs.transparent.tester.hit_rule",
            name = matched_name
        );

        div()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(soft_border(is_dark))
            .bg(section_card_bg(is_dark))
            .flex()
            .items_center()
            .gap_2()
            .text_xs()
            .child(
                div()
                    .flex_shrink_0()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.muted_foreground)
                    .child(t!(lang, "prefs.transparent.tester.live_prefix")),
            )
            .child(
                div()
                    .id("tp-test-app-tip")
                    .w(px(148.))
                    .flex_shrink_0()
                    .input_value_tooltip(&self.tp.test_app_input, false)
                    .child(Input::new(&self.tp.test_app_input).small()),
            )
            .child(
                div()
                    .id("tp-test-host-tip")
                    .w(px(184.))
                    .flex_shrink_0()
                    .font_family("Menlo")
                    .input_value_tooltip(&self.tp.test_host_input, true)
                    .child(Input::new(&self.tp.test_host_input).small()),
            )
            .child(
                Icon::new(LucideIcon::ArrowRight)
                    .size(px(12.))
                    .text_color(theme.muted_foreground),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        div()
                            .id("tp-test-hit-tip")
                            .flex_1()
                            .min_w(px(0.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.foreground)
                            .truncate()
                            .full_text_tooltip(hit_label.clone(), false)
                            .child(hit_label),
                    )
                    .child(
                        div()
                            .id("tp-test-pill-tip")
                            .flex_shrink_0()
                            .max_w(px(240.))
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(pill_color.opacity(0.13))
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pill_color)
                            .truncate()
                            .full_text_tooltip(pill_text.clone(), false)
                            .child(pill_text),
                    )
                    .when(mitm_decrypt, |el| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .px_2()
                                .py_0p5()
                                .rounded_full()
                                .bg(amber.opacity(0.15))
                                .flex()
                                .items_center()
                                .gap_1()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(amber)
                                .child(Icon::new(LucideIcon::LockOpen).size(px(10.5)))
                                .child(t!(lang, "prefs.transparent.tester.mitm_decrypt")),
                        )
                    }),
            )
    }

    pub(super) fn load_transparent_from_config(
        &mut self,
        tp: TransparentConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.tp.default_action = tp.default_action;
        self.tp.default_proxy_id = tp.default_proxy_id;
        self.tp.default_udp_block = tp.default_udp.block;
        self.tp.default_udp_allow_ports = tp
            .default_udp
            .allow_ports
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.tp
            .default_udp_ports_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.tp.servers = tp
            .proxies
            .into_iter()
            .map(ProxyServerDraft::from_model)
            .collect();
        self.tp.rules = tp.rules.into_iter().map(RuleDraft::from_model).collect();
        self.tp.selected_rule = self
            .tp
            .rules
            .first()
            .map(|r| RuleSelection::Custom(r.id.clone()))
            .unwrap_or(RuleSelection::DefaultFallback);
        self.tp.selected_server = ServerSelection::BuiltinLocal;
        self.sync_proxy_select_items(window, cx);
        self.load_selected_rule_into_inputs(window, cx);
        self.load_selected_server_into_inputs(window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::{AppLanguage, RuleDraft, TransparentAction, TransparentRule, UdpPolicy};

    #[test]
    fn rule_draft_roundtrip_preserves_block_action_ports_and_udp_policy() {
        let orig = TransparentRule {
            id: "blk-1".to_string(),
            name: "Block Telemetry".to_string(),
            enabled: true,
            apps: vec!["curl".to_string()],
            hosts: vec!["*.tracker.example".to_string()],
            ports: vec!["443".to_string(), "8000-8080".to_string()],
            action: TransparentAction::Block,
            proxy_id: None,
            udp: UdpPolicy {
                block: true,
                allow_ports: vec!["53".to_string(), "0-123".to_string()],
            },
        };
        let draft = RuleDraft::from_model(orig.clone());
        assert_eq!(draft.action, TransparentAction::Block);
        assert_eq!(draft.ports, orig.ports);
        assert!(draft.udp_block);
        assert_eq!(draft.udp_allow_ports, vec!["53", "0-123"]);
        let roundtripped = draft.to_model(AppLanguage::En);
        assert_eq!(roundtripped.action, TransparentAction::Block);
        assert_eq!(roundtripped.ports, orig.ports);
        assert_eq!(roundtripped.udp, orig.udp);
    }
}
