use std::net::IpAddr;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{Select, SelectItem};
use gpui_kit::component::{Icon, IndexPath, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_mitm::{MitmFlowContext, evaluate_mitm};
use proxytap_transparent::{
    DetailedMatchResult, FlowContext, HostTokenKind, MatchDecision, RuleMatchOrigin,
    TransparentAction, TransparentMode, TransparentProxyServer, TransparentRule,
    TransparentRuntimeSnapshot, TransparentStatus, classify_host_token, evaluate_flow_detailed,
    validate_app_token,
};
use proxytap_tray::config::AppLanguage;
use uuid::Uuid;

use crate::platform::show_hud_toast;

use super::i18n::tr;
use super::prefs_view::{PrefsTab, PrefsView};
use super::tag_input::{
    TagKind, chips_from_model_tokens, commit_tag_tokens, host_token_error_detail,
    model_tokens_from_chips, render_tag_input_box, summarize_chips,
};
use super::theme::{
    elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg, soft_border,
    soft_pill_bg, success_color, warning_color,
};
use super::window_shell::restore_window_focus;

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
            tr(lang, "未命名代理", "Untitled Proxy").to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn endpoint_summary(&self, lang: AppLanguage) -> String {
        let host = self.host.trim();
        let port = self.port_text.trim();
        let host_disp = if host.is_empty() {
            tr(lang, "未填写", "Not set")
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
            return Err(match lang {
                AppLanguage::Zh => format!("代理服务器「{label}」的地址不能为空"),
                AppLanguage::En => format!("Proxy server \"{label}\" host cannot be empty"),
            });
        }
        if !proxytap_transparent::is_valid_proxy_host(&host) {
            return Err(match lang {
                AppLanguage::Zh => format!("代理服务器「{label}」的地址包含非法空白或控制字符"),
                AppLanguage::En => {
                    format!(
                        "Proxy server \"{label}\" host contains invalid whitespace or control characters"
                    )
                }
            });
        }
        let port = self
            .port_text
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| match lang {
                AppLanguage::Zh => format!("代理服务器「{label}」的端口必须在 1-65535 之间"),
                AppLanguage::En => {
                    format!("Proxy server \"{label}\" port must be between 1 and 65535")
                }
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
        }
    }

    pub fn display_name(&self, lang: AppLanguage) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            tr(lang, "未命名规则", "Untitled Rule").to_string()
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
        }
    }
}

impl PrefsView {
    pub(super) fn selected_custom_rule_index(&self) -> Option<usize> {
        match &self.tp_selected_rule {
            RuleSelection::Custom(id) => self.tp_rules.iter().position(|r| r.id == *id),
            _ => None,
        }
    }

    pub(super) fn selected_custom_rule_mut(&mut self) -> Option<&mut RuleDraft> {
        let idx = self.selected_custom_rule_index()?;
        self.tp_rules.get_mut(idx)
    }

    pub(super) fn selected_custom_server_index(&self) -> Option<usize> {
        match &self.tp_selected_server {
            ServerSelection::Custom(id) => self.tp_servers.iter().position(|s| s.id == *id),
            ServerSelection::BuiltinLocal => None,
        }
    }

    pub(super) fn selected_custom_server_mut(&mut self) -> Option<&mut ProxyServerDraft> {
        let idx = self.selected_custom_server_index()?;
        self.tp_servers.get_mut(idx)
    }

    pub(super) fn flush_selected_rule_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pending_name = self.tp_rule_name_input.read(cx).value().to_string();
        let pending_apps = self.tp_rule_apps_input.read(cx).value().to_string();
        let pending_hosts = self.tp_rule_hosts_input.read(cx).value().to_string();

        if let Some(idx) = self.selected_custom_rule_index()
            && let Some(rule) = self.tp_rules.get_mut(idx)
        {
            rule.name = pending_name;
            commit_tag_tokens(&mut rule.apps, &pending_apps);
            commit_tag_tokens(&mut rule.hosts, &pending_hosts);
        }

        let prev = self.tp_syncing_inputs;
        self.tp_syncing_inputs = true;
        if !pending_apps.is_empty() {
            self.tp_rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        if !pending_hosts.is_empty() {
            self.tp_rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.tp_syncing_inputs = prev;
    }

    pub(super) fn flush_selected_server_inputs(&mut self, cx: &App) {
        if let Some(idx) = self.selected_custom_server_index()
            && let Some(srv) = self.tp_servers.get_mut(idx)
        {
            srv.name = self.tp_srv_name_input.read(cx).value().to_string();
            srv.host = self.tp_srv_host_input.read(cx).value().to_string();
            srv.port_text = self.tp_srv_port_input.read(cx).value().to_string();
            srv.username = self.tp_srv_user_input.read(cx).value().to_string();
            srv.password = self.tp_srv_pass_input.read(cx).value().to_string();
        }
    }

    pub(super) fn build_proxy_choices(&self, cx: &App) -> Vec<ProxyChoice> {
        let lang = self.language;
        let builtin_ep = self.live_builtin_endpoint_display(cx);
        let builtin_title = match lang {
            AppLanguage::Zh => format!("ProxyTap 本地代理 ({builtin_ep}) · 内置"),
            AppLanguage::En => format!("ProxyTap Local Proxy ({builtin_ep}) · Built-in"),
        };
        let mut choices = Vec::with_capacity(1 + self.tp_servers.len());
        choices.push(ProxyChoice {
            id: BUILTIN_SERVER_ID.to_string(),
            title: SharedString::from(builtin_title),
        });
        for srv in &self.tp_servers {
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
            && let Some(pos) = self.tp_servers.iter().position(|s| s.id == id)
        {
            return IndexPath::default().row(pos + 1);
        }
        IndexPath::default().row(0)
    }

    pub(super) fn sync_proxy_select_items(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prev = self.tp_syncing_inputs;
        self.tp_syncing_inputs = true;

        let choices = self.build_proxy_choices(cx);
        let def_ix = self.proxy_choice_index(self.tp_default_proxy_id.as_deref());
        let rule_proxy_id = self
            .selected_custom_rule_index()
            .and_then(|i| self.tp_rules.get(i))
            .and_then(|r| r.proxy_id.clone());
        let rule_ix = self.proxy_choice_index(rule_proxy_id.as_deref());

        self.tp_default_proxy_select.update(cx, |sel, cx| {
            sel.set_items(choices.clone(), window, cx);
            sel.set_selected_index(Some(def_ix), window, cx);
        });
        self.tp_rule_proxy_select.update(cx, |sel, cx| {
            sel.set_items(choices, window, cx);
            sel.set_selected_index(Some(rule_ix), window, cx);
        });

        self.tp_syncing_inputs = prev;
    }

    pub(super) fn load_selected_rule_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.tp_syncing_inputs;
        self.tp_syncing_inputs = true;

        let current = self
            .selected_custom_rule_index()
            .and_then(|i| self.tp_rules.get(i))
            .cloned();
        if let Some(rule) = current {
            self.tp_rule_name_input
                .update(cx, |s, cx| s.set_value(rule.name, window, cx));
            self.tp_rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.tp_rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            let ix = self.proxy_choice_index(rule.proxy_id.as_deref());
            self.tp_rule_proxy_select
                .update(cx, |s, cx| s.set_selected_index(Some(ix), window, cx));
        }

        self.tp_syncing_inputs = prev;
    }

    pub(super) fn load_selected_server_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.tp_syncing_inputs;
        self.tp_syncing_inputs = true;

        let current = self
            .selected_custom_server_index()
            .and_then(|i| self.tp_servers.get(i))
            .cloned();
        if let Some(srv) = current {
            self.tp_srv_name_input
                .update(cx, |s, cx| s.set_value(srv.name, window, cx));
            self.tp_srv_host_input
                .update(cx, |s, cx| s.set_value(srv.host, window, cx));
            self.tp_srv_port_input
                .update(cx, |s, cx| s.set_value(srv.port_text, window, cx));
            self.tp_srv_user_input
                .update(cx, |s, cx| s.set_value(srv.username, window, cx));
            self.tp_srv_pass_input
                .update(cx, |s, cx| s.set_value(srv.password, window, cx));
        }

        self.tp_syncing_inputs = prev;
    }

    fn select_rule(&mut self, sel: RuleSelection, window: &mut Window, cx: &mut Context<Self>) {
        if self.tp_selected_rule == sel {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.tp_selected_rule = sel;
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn select_server(&mut self, sel: ServerSelection, window: &mut Window, cx: &mut Context<Self>) {
        if self.tp_selected_server == sel {
            return;
        }
        self.flush_selected_server_inputs(cx);
        self.tp_selected_server = sel;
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
        self.tp_sub_tab = TransparentSubTab::Servers;
        self.tp_selected_server = sel;
        self.load_selected_server_into_inputs(window, cx);
        cx.notify();
    }

    fn add_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_rule_inputs(window, cx);
        let lang = self.language;
        let num = self.tp_rules.len() + 1;
        let id = format!("rule-{}", Uuid::new_v4());
        let name = match lang {
            AppLanguage::Zh => format!("新规则 {num}"),
            AppLanguage::En => format!("New Rule {num}"),
        };
        self.tp_rules.push(RuleDraft {
            id: id.clone(),
            name,
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*.example.com".to_string()],
            ports: Vec::new(),
            action: TransparentAction::Proxy,
            proxy_id: None,
        });
        self.tp_selected_rule = RuleSelection::Custom(id);
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_rule_index() else {
            return;
        };
        self.tp_rules.remove(idx);
        self.tp_selected_rule = if self.tp_rules.is_empty() {
            RuleSelection::DefaultFallback
        } else {
            let next_idx = idx.min(self.tp_rules.len() - 1);
            RuleSelection::Custom(self.tp_rules[next_idx].id.clone())
        };
        self.load_selected_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn move_selected_rule(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_rule_index() else {
            return;
        };
        let target = idx as isize + delta;
        if target < 0 || target as usize >= self.tp_rules.len() {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.tp_rules.swap(idx, target as usize);
        cx.notify();
    }

    fn add_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_server_inputs(cx);
        let lang = self.language;
        let num = self.tp_servers.len() + 1;
        let id = format!("srv-{}", Uuid::new_v4());
        let name = match lang {
            AppLanguage::Zh => format!("HTTP 代理 {num}"),
            AppLanguage::En => format!("HTTP Proxy {num}"),
        };
        self.tp_servers.push(ProxyServerDraft {
            id: id.clone(),
            name,
            host: "127.0.0.1".to_string(),
            port_text: "8080".to_string(),
            auth_enabled: false,
            username: String::new(),
            password: String::new(),
        });
        self.tp_selected_server = ServerSelection::Custom(id);
        self.sync_proxy_select_items(window, cx);
        self.load_selected_server_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_custom_server_index() else {
            return;
        };
        let removed_id = self.tp_servers.remove(idx).id;
        for rule in &mut self.tp_rules {
            if rule.proxy_id.as_deref() == Some(removed_id.as_str()) {
                rule.proxy_id = None;
            }
        }
        if self.tp_default_proxy_id.as_deref() == Some(removed_id.as_str()) {
            self.tp_default_proxy_id = None;
        }
        self.tp_selected_server = if self.tp_servers.is_empty() {
            ServerSelection::BuiltinLocal
        } else {
            let next_idx = idx.min(self.tp_servers.len() - 1);
            ServerSelection::Custom(self.tp_servers[next_idx].id.clone())
        };
        self.sync_proxy_select_items(window, cx);
        self.load_selected_server_into_inputs(window, cx);
        show_hud_toast(
            tr(
                self.language,
                "已删除代理，关联规则已安全回退到「ProxyTap 本地代理」",
                "Proxy deleted; referencing rules fell back to ProxyTap Local Proxy",
            ),
            cx,
        );
        cx.notify();
    }

    fn server_display_name(&self, proxy_id: Option<&str>, lang: AppLanguage) -> String {
        if let Some(id) = proxy_id
            && id != BUILTIN_SERVER_ID
            && let Some(srv) = self.tp_servers.iter().find(|s| s.id == id)
        {
            return srv.display_name(lang);
        }
        tr(lang, "ProxyTap 本地代理", "ProxyTap Local Proxy").to_string()
    }

    fn server_ref_count(&self, server_id: Option<&str>) -> usize {
        let mut count = 0usize;
        for rule in &self.tp_rules {
            if rule.action == TransparentAction::Proxy {
                let effective = rule.proxy_id.as_deref().filter(|id| {
                    *id != BUILTIN_SERVER_ID && self.tp_servers.iter().any(|s| s.id == *id)
                });
                if effective == server_id {
                    count += 1;
                }
            }
        }
        if self.tp_default_action == TransparentAction::Proxy {
            let default_effective = self.tp_default_proxy_id.as_deref().filter(|id| {
                *id != BUILTIN_SERVER_ID && self.tp_servers.iter().any(|s| s.id == *id)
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
    ) -> Result<(Vec<TransparentProxyServer>, Vec<TransparentRule>), String> {
        let mut proxies = Vec::with_capacity(self.tp_servers.len());
        for srv in &self.tp_servers {
            proxies.push(srv.to_validated_model(lang)?);
        }

        let mut rules = Vec::with_capacity(self.tp_rules.len());
        for (idx, rule) in self.tp_rules.iter().enumerate() {
            let label = rule.display_name(lang);
            for app_tok in &rule.apps {
                if let Err(err) = validate_app_token(app_tok) {
                    let reason = host_token_error_detail(HostTokenKind::Invalid(err), lang);
                    return Err(match lang {
                        AppLanguage::Zh => {
                            format!(
                                "透明代理规则 #{}「{label}」中的应用匹配「{app_tok}」无效：{reason}",
                                idx + 1
                            )
                        }
                        AppLanguage::En => {
                            format!(
                                "Rule #{} \"{label}\" has invalid app pattern \"{app_tok}\": {reason}",
                                idx + 1
                            )
                        }
                    });
                }
            }
            for host_tok in &rule.hosts {
                if let Some(kind) = classify_host_token(host_tok)
                    && !kind.is_valid()
                {
                    let reason = host_token_error_detail(kind, lang);
                    return Err(match lang {
                        AppLanguage::Zh => {
                            format!(
                                "透明代理规则 #{}「{label}」中的目标主机「{host_tok}」无效：{reason}",
                                idx + 1
                            )
                        }
                        AppLanguage::En => {
                            format!(
                                "Rule #{} \"{label}\" has invalid target host \"{host_tok}\": {reason}",
                                idx + 1
                            )
                        }
                    });
                }
            }
            rules.push(rule.to_model(lang));
        }

        Ok((proxies, rules))
    }

    fn simulate_live_match(&self, cx: &App) -> (DetailedMatchResult, bool) {
        let lang = self.language;
        let (local_host, local_port) = self.live_builtin_endpoint(cx);
        let mitm_cfg = self.build_preview_mitm_config(lang);
        let snapshot = TransparentRuntimeSnapshot {
            cmd: "simulate".to_string(),
            proxy_active: true,
            mode: TransparentMode::Global,
            local_http_host: local_host,
            local_http_port: local_port,
            default_action: self.tp_default_action,
            default_proxy_id: self.tp_default_proxy_id.clone(),
            proxies: self
                .tp_servers
                .iter()
                .map(ProxyServerDraft::to_preview_model)
                .collect(),
            host_pid: 0,
            ss_server_host: self.controller.config().selected().map(|s| s.host.clone()),
            ss_server_port: self
                .controller
                .config()
                .selected()
                .map(|s| s.port)
                .unwrap_or(0),
            rules: self.tp_rules.iter().map(|r| r.to_model(lang)).collect(),
            mitm: mitm_cfg.clone(),
            mitm_internal_token: None,
            pac_proxy_domains: None,
            pac_direct_domains: None,
        };

        let raw_app = self.tp_test_app_input.read(cx).value().trim().to_string();
        let mut app_identities = Vec::new();
        if !raw_app.is_empty() {
            app_identities.push(raw_app.clone());
            if let Some(stripped) = raw_app.strip_suffix(".app")
                && !stripped.is_empty()
            {
                app_identities.push(stripped.to_string());
            }
        }

        let raw_host = self.tp_test_host_input.read(cx).value().trim().to_string();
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

        let route_res = evaluate_flow_detailed(
            &snapshot,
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

        let (status_dot, status_label) = match &self.tp_status {
            TransparentStatus::Running => (green, tr(lang, "扩展运行中", "Extension Running")),
            TransparentStatus::Starting => (amber, tr(lang, "扩展启动中", "Extension Starting")),
            TransparentStatus::NeedsApproval => (amber, tr(lang, "等待系统批准", "Needs Approval")),
            TransparentStatus::NotInApplications => (
                amber,
                tr(lang, "需移至 /Applications", "Move to /Applications"),
            ),
            TransparentStatus::NotInstalled => (
                theme.muted_foreground,
                tr(lang, "未安装扩展", "Not Installed"),
            ),
            TransparentStatus::Stopped => (
                theme.muted_foreground,
                tr(lang, "扩展已停止", "Extension Stopped"),
            ),
            TransparentStatus::Error(_) => {
                (theme.danger, tr(lang, "扩展状态异常", "Extension Error"))
            }
        };

        let is_rules = self.tp_sub_tab == TransparentSubTab::Rules;
        let sim_result = self.tp_show_tester.then(|| self.simulate_live_match(cx));
        let rules_total = self.tp_rules.len() + 2;
        let servers_total = self.tp_servers.len() + 1;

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
                                        this.tp_sub_tab = TransparentSubTab::Rules;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "路由规则", "Proxification Rules"))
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
                                        this.tp_sub_tab = TransparentSubTab::Servers;
                                        this.load_selected_server_into_inputs(window, cx);
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "代理服务器", "Proxy Servers"))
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
                                    .bg(if self.tp_show_tester {
                                        theme.primary.opacity(0.12)
                                    } else {
                                        soft_pill_bg(is_dark)
                                    })
                                    .hover(|s| s.bg(theme.primary.opacity(0.16)))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(if self.tp_show_tester {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if self.tp_show_tester {
                                        theme.primary
                                    } else {
                                        theme.foreground
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.tp_show_tester = !this.tp_show_tester;
                                        cx.notify();
                                    }))
                                    .child(Icon::new(LucideIcon::FlaskConical).size(px(12.5)))
                                    .child(tr(lang, "匹配测试器", "Rule Tester")),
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
                tr(lang, "Localhost & 防回环", "Localhost & Anti-Loop").to_string()
            }
            RuleMatchOrigin::CustomRule { index, name, .. } => format!("#{} {name}", index + 1),
            RuleMatchOrigin::DefaultFallback => {
                tr(lang, "Default (默认兜底)", "Default (Fallback)").to_string()
            }
            RuleMatchOrigin::ProxyInactive => {
                tr(lang, "主开关已关闭", "Master Switch Off").to_string()
            }
        };

        let (pill_color, pill_text) = match &res.decision {
            MatchDecision::Direct => (green, tr(lang, "直接访问", "Direct").to_string()),
            MatchDecision::Block => (theme.danger, tr(lang, "阻止", "Block").to_string()),
            MatchDecision::Proxy(ep) => {
                let srv_name = if ep.is_local_builtin {
                    tr(lang, "ProxyTap 本地代理", "ProxyTap Local Proxy").to_string()
                } else {
                    ep.name.clone()
                };
                let label = match lang {
                    AppLanguage::Zh => format!("走代理：{srv_name} ({})", ep.display_address()),
                    AppLanguage::En => format!("Proxy: {srv_name} ({})", ep.display_address()),
                };
                (theme.primary, label)
            }
        };

        let hit_label = match lang {
            AppLanguage::Zh => format!("命中「{matched_name}」"),
            AppLanguage::En => format!("Matched \"{matched_name}\""),
        };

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
                    .child(tr(lang, "实时模拟：", "Live Test:")),
            )
            .child(
                div()
                    .w(px(148.))
                    .flex_shrink_0()
                    .child(Input::new(&self.tp_test_app_input).small()),
            )
            .child(
                div()
                    .w(px(184.))
                    .flex_shrink_0()
                    .font_family("Menlo")
                    .child(Input::new(&self.tp_test_host_input).small()),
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
                            .flex_1()
                            .min_w(px(0.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.foreground)
                            .truncate()
                            .child(hit_label),
                    )
                    .child(
                        div()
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
                                .child(tr(lang, "中间人解密", "MITM Decrypt")),
                        )
                    }),
            )
    }

    fn render_rules_view(
        &self,
        sim_result: Option<&DetailedMatchResult>,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let q = self
            .tp_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let matched_loopback = matches!(
            sim_result.map(|r| &r.origin),
            Some(RuleMatchOrigin::BuiltinLoopback)
        );
        let matched_default = matches!(
            sim_result.map(|r| &r.origin),
            Some(RuleMatchOrigin::DefaultFallback)
        );
        let matched_custom_id = sim_result.and_then(|r| match &r.origin {
            RuleMatchOrigin::CustomRule { id, .. } => Some(id.as_str()),
            _ => None,
        });

        let show_loopback = q.is_empty()
            || "localhost 防回环 127.0.0.1 内置 direct 局域网 anti-loop builtin"
                .contains(q.as_str());
        let show_default =
            q.is_empty() || "default 默认 兜底 代理 direct fallback proxy".contains(q.as_str());

        let sel_idx = self.selected_custom_rule_index();
        let can_del = sel_idx.is_some();
        let can_up = sel_idx.is_some_and(|i| i > 0);
        let can_down = sel_idx.is_some_and(|i| i + 1 < self.tp_rules.len());

        let footer_count = match lang {
            AppLanguage::Zh => format!("{} 条自定义", self.tp_rules.len()),
            AppLanguage::En => format!("{} custom", self.tp_rules.len()),
        };

        let def_is_direct = self.tp_default_action == TransparentAction::Direct;
        let (def_badge_text, def_badge_color) = if def_is_direct {
            (tr(lang, "直接访问", "Direct").to_string(), green)
        } else {
            (
                self.server_display_name(self.tp_default_proxy_id.as_deref(), lang),
                theme.primary,
            )
        };

        let mut list_items: Vec<AnyElement> = Vec::new();

        // 1. Pinned Top Preset: Localhost & Anti-Loop (clean vector Lock icon, zero truncation!)
        if show_loopback {
            let selected = self.tp_selected_rule == RuleSelection::BuiltinLoopback;
            list_items.push(
                div()
                    .id("tp-rule-preset-loopback")
                    .cursor_pointer()
                    .px_3()
                    .py_2p5()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(if selected {
                        theme.primary
                    } else {
                        soft_border(is_dark)
                    })
                    .bg(if selected {
                        elevated_card_bg(is_dark)
                    } else {
                        elevated_card_bg(is_dark).opacity(0.72)
                    })
                    .when(selected, |el| el.shadow_xs())
                    .when(!selected, |el| {
                        el.hover(|s| s.bg(elevated_card_bg(is_dark)))
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.select_rule(RuleSelection::BuiltinLoopback, window, cx);
                    }))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        Icon::new(LucideIcon::Lock)
                                            .size(px(12.))
                                            .text_color(theme.muted_foreground),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(tr(
                                                lang,
                                                "Localhost & 防回环",
                                                "Localhost & Anti-Loop",
                                            )),
                                    )
                                    .when(matched_loopback, |el| {
                                        el.child(hit_badge(tr(lang, "命中", "Hit"), green))
                                    }),
                            )
                            .child(soft_badge(
                                tr(lang, "直接访问", "Direct").to_string(),
                                green,
                            )),
                    )
                    .child(
                        div()
                            .pl(px(18.))
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .child("ProxyTap.app · 127.0.0.1 · localhost · LAN"),
                    )
                    .into_any_element(),
            );
        }

        // Section divider
        let custom_count_text = match lang {
            AppLanguage::Zh => format!("{} 条", self.tp_rules.len()),
            AppLanguage::En => format!("{}", self.tp_rules.len()),
        };
        list_items.push(
            div()
                .px_1()
                .pt_1p5()
                .pb_0p5()
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(tr(lang, "自定义规则", "Custom Rules"))
                .child(custom_count_text)
                .into_any_element(),
        );

        // 2. Ordered Custom User Rules
        for (idx, rule) in self.tp_rules.iter().enumerate() {
            if !q.is_empty() {
                let hay = format!(
                    "{} {} {}",
                    rule.name,
                    rule.apps.join(" "),
                    rule.hosts.join(" ")
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            let rule_id = rule.id.clone();
            let toggle_id = rule.id.clone();
            let selected = self.tp_selected_rule == RuleSelection::Custom(rule.id.clone());
            let hit = matched_custom_id == Some(rule.id.as_str());
            let (badge_label, badge_color) = match rule.action {
                TransparentAction::Direct => (tr(lang, "直接访问", "Direct").to_string(), green),
                TransparentAction::Block => {
                    (tr(lang, "拒绝连接", "Block").to_string(), theme.danger)
                }
                TransparentAction::Proxy => (
                    self.server_display_name(rule.proxy_id.as_deref(), lang),
                    theme.primary,
                ),
            };
            let app_summary = summarize_chips(&rule.apps);
            let host_summary = summarize_chips(&rule.hosts);
            let summary_line = match lang {
                AppLanguage::Zh => format!("应用: {app_summary} · 目标: {host_summary}"),
                AppLanguage::En => format!("Apps: {app_summary} · Hosts: {host_summary}"),
            };

            list_items.push(
                div()
                    .id(("tp-rule-row", idx))
                    .cursor_pointer()
                    .px_3()
                    .py_2p5()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(if selected {
                        theme.primary
                    } else {
                        soft_border(is_dark)
                    })
                    .bg(elevated_card_bg(is_dark))
                    .when(selected, |el| el.shadow_xs())
                    .when(!rule.enabled, |el| el.opacity(0.5))
                    .when(!selected, |el| {
                        el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_rule(RuleSelection::Custom(rule_id.clone()), window, cx);
                    }))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .child(
                                                Checkbox::new(("tp-rule-cb", idx))
                                                    .small()
                                                    .checked(rule.enabled)
                                                    .on_click(cx.listener(
                                                        move |this, checked: &bool, _window, cx| {
                                                            if let Some(r) = this
                                                                .tp_rules
                                                                .iter_mut()
                                                                .find(|r| r.id == toggle_id)
                                                            {
                                                                r.enabled = *checked;
                                                                cx.notify();
                                                            }
                                                        },
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(format!("#{}", idx + 1)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(rule.display_name(lang)),
                                    )
                                    .when(hit, |el| {
                                        el.child(hit_badge(tr(lang, "命中", "Hit"), theme.primary))
                                    }),
                            )
                            .child(soft_badge(badge_label, badge_color)),
                    )
                    .child(
                        div()
                            .pl_6()
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .child(summary_line),
                    )
                    .into_any_element(),
            );
        }

        if self.tp_rules.is_empty() {
            list_items.push(
                div()
                    .px_3p5()
                    .py_4()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(soft_border(is_dark))
                    .bg(elevated_card_bg(is_dark).opacity(0.45))
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(tr(
                        lang,
                        "暂无自定义规则，点击左下角「新建」添加直连或代理规则。",
                        "No custom rules yet. Click \"New\" below to add a direct or proxy rule.",
                    ))
                    .into_any_element(),
            );
        }

        // 3. Pinned Bottom Preset: Default Fallback (supports BOTH Direct & Proxy!)
        if show_default {
            let selected = self.tp_selected_rule == RuleSelection::DefaultFallback;
            let def_sub = if def_is_direct {
                tr(
                    lang,
                    "未命中上方规则的流量默认直连（适合与 PAC 双开）",
                    "Unmatched traffic connects directly (ideal with PAC)",
                )
            } else {
                tr(
                    lang,
                    "未命中上方规则的流量统一走默认代理",
                    "Fallback for all unmatched outbound traffic",
                )
            };
            list_items.push(
                div()
                    .pt_1()
                    .child(
                        div()
                            .id("tp-rule-preset-default")
                            .cursor_pointer()
                            .px_3()
                            .py_2p5()
                            .rounded(px(9.))
                            .border_1()
                            .border_color(if selected {
                                theme.primary
                            } else {
                                soft_border(is_dark)
                            })
                            .bg(if selected {
                                elevated_card_bg(is_dark)
                            } else {
                                elevated_card_bg(is_dark).opacity(0.72)
                            })
                            .when(selected, |el| el.shadow_xs())
                            .when(!selected, |el| {
                                el.hover(|s| s.bg(elevated_card_bg(is_dark)))
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.select_rule(RuleSelection::DefaultFallback, window, cx);
                            }))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(LucideIcon::Lock)
                                                    .size(px(12.))
                                                    .text_color(theme.muted_foreground),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .child(tr(
                                                        lang,
                                                        "Default（默认兜底）",
                                                        "Default (Fallback)",
                                                    )),
                                            )
                                            .when(matched_default, |el| {
                                                el.child(hit_badge(
                                                    tr(lang, "命中", "Hit"),
                                                    def_badge_color,
                                                ))
                                            }),
                                    )
                                    .child(soft_badge(def_badge_text, def_badge_color)),
                            )
                            .child(
                                div()
                                    .pl(px(18.))
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .truncate()
                                    .child(def_sub),
                            ),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .overflow_hidden()
            // Left Master List
            .child(
                div()
                    .w(px(380.))
                    .flex_shrink_0()
                    .min_h(px(0.))
                    .border_r_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_3()
                            .py_2()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(Input::new(&self.tp_search_input).small()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(tr(lang, "首条命中", "First match")),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-rules-list-scroll")
                            .child(
                                div()
                                    .w_full()
                                    .px_3()
                                    .py_2p5()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .children(list_items),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .h(px(40.))
                            .px_3()
                            .border_t_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-add",
                                            LucideIcon::Plus,
                                            true,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.add_rule(window, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-del",
                                            LucideIcon::Minus,
                                            can_del,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_del,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.delete_selected_rule(window, cx);
                                                }))
                                            },
                                        ),
                                    )
                                    .child(
                                        div().w(px(1.)).h(px(14.)).mx_1().bg(soft_border(is_dark)),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-up",
                                            LucideIcon::ChevronUp,
                                            can_up,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_up,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.move_selected_rule(-1, window, cx);
                                                }))
                                            },
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-down",
                                            LucideIcon::ChevronDown,
                                            can_down,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_down,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.move_selected_rule(1, window, cx);
                                                }))
                                            },
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(footer_count),
                            ),
                    ),
            )
            // Right Detail Editor
            .child(self.render_rule_detail(lang, theme, window, cx))
            .into_any_element()
    }

    fn render_rule_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);

        match &self.tp_selected_rule {
            RuleSelection::BuiltinLoopback => {
                // Concrete, plain-language real processes and live concrete addresses (zero jargon!)
                let excluded_processes = [
                    "ProxyTap.app",
                    "proxytap-app",
                    "proxytap-daemon",
                    "com.nullptrpanic.proxytap",
                    "com.nullptrpanic.proxytap.extension",
                ];

                let mut direct_addresses: Vec<String> = vec![
                    "localhost".to_string(),
                    "*.local".to_string(),
                    "127.0.0.0/8".to_string(),
                    "::1/128".to_string(),
                    "169.254.0.0/16".to_string(),
                    "fe80::/10".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                    "fc00::/7".to_string(),
                ];

                // Append live selected Shadowsocks server address
                if let Some(ss) = self.controller.config().selected() {
                    let ep = if ss.host.contains(':') && !ss.host.starts_with('[') {
                        format!("[{}]:{}", ss.host, ss.port)
                    } else {
                        format!("{}:{}", ss.host, ss.port)
                    };
                    if !direct_addresses.contains(&ep) {
                        direct_addresses.push(ep);
                    }
                }
                // Append any non-loopback custom HTTP proxy addresses
                for srv in &self.tp_servers {
                    let h = srv.host.trim();
                    if !h.is_empty()
                        && !h.eq_ignore_ascii_case("localhost")
                        && h != "127.0.0.1"
                        && h != "::1"
                    {
                        let ep = srv.endpoint_summary(lang);
                        if !direct_addresses.contains(&ep) {
                            direct_addresses.push(ep);
                        }
                    }
                }

                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(LucideIcon::Lock)
                                                    .size(px(14.))
                                                    .text_color(theme.muted_foreground),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(tr(
                                                        lang,
                                                        "Localhost & 防回环",
                                                        "Localhost & Anti-Loop",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "始终最先匹配，防止 ProxyTap 自身流量与本机回环死循环（不可修改）。",
                                                "Always evaluated first to prevent self-proxy and loopback routing loops (locked).",
                                            )),
                                    ),
                            )
                            .child(soft_badge(
                                tr(lang, "直接访问", "Direct").to_string(),
                                green,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-loopback")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_5()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(field_label(
                                                tr(
                                                    lang,
                                                    "不走透明代理的本机进程",
                                                    "Excluded Local Processes",
                                                ),
                                                theme,
                                            ))
                                            .child(div().flex().flex_wrap().gap_1p5().children(
                                                excluded_processes
                                                    .into_iter()
                                                    .map(|chip| mono_chip(chip, is_dark, theme)),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(field_label(
                                                tr(
                                                    lang,
                                                    "始终直连的地址（含本机、局域网与当前代理服务器）",
                                                    "Always Direct Addresses (Loopback, LAN & Active Upstream Servers)",
                                                ),
                                                theme,
                                            ))
                                            .child(div().flex().flex_wrap().gap_1p5().children(
                                                direct_addresses
                                                    .into_iter()
                                                    .map(|chip| mono_chip(chip, is_dark, theme)),
                                            )),
                                    ),
                            ),
                    )
            }
            RuleSelection::DefaultFallback => {
                let is_direct = self.tp_default_action == TransparentAction::Direct;
                let def_srv_name =
                    self.server_display_name(self.tp_default_proxy_id.as_deref(), lang);
                let def_endpoint = if let Some(id) = self.tp_default_proxy_id.as_deref()
                    && id != BUILTIN_SERVER_ID
                    && let Some(srv) = self.tp_servers.iter().find(|s| s.id == id)
                {
                    srv.endpoint_summary(lang)
                } else {
                    self.live_builtin_endpoint_display(cx)
                };
                let target_server_sel = self
                    .tp_default_proxy_id
                    .as_deref()
                    .filter(|id| {
                        *id != BUILTIN_SERVER_ID && self.tp_servers.iter().any(|s| s.id == *id)
                    })
                    .map(|id| ServerSelection::Custom(id.to_string()))
                    .unwrap_or(ServerSelection::BuiltinLocal);
                let proxy_explain = match lang {
                    AppLanguage::Zh => format!(
                        "当前默认代理：{def_srv_name}（{def_endpoint}）。未命中上方自定义规则的连接都会统一转发到此代理。"
                    ),
                    AppLanguage::En => format!(
                        "Default proxy: {def_srv_name} ({def_endpoint}). All unmatched flows are routed through this proxy."
                    ),
                };

                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(LucideIcon::Lock)
                                                    .size(px(14.))
                                                    .text_color(theme.muted_foreground),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(tr(
                                                        lang,
                                                        "Default（默认兜底规则）",
                                                        "Default (Fallback Rule)",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "当所有上方自定义规则均未命中时按此动作处理（固定在最底部）。",
                                                "Applies when no custom rule above matches (pinned to bottom).",
                                            )),
                                    ),
                            )
                            .child(soft_badge(
                                if is_direct {
                                    tr(lang, "直接访问", "Direct").to_string()
                                } else {
                                    def_srv_name
                                },
                                if is_direct { green } else { theme.primary },
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-default")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .child(
                                        div()
                                            .flex()
                                            .gap_3()
                                            .child(summary_card(
                                                tr(lang, "匹配应用", "Applications"),
                                                tr(lang, "*（所有应用）", "* (All Applications)"),
                                                is_dark,
                                                theme,
                                            ))
                                            .child(summary_card(
                                                tr(lang, "匹配目标主机", "Target Hosts"),
                                                tr(lang, "*（所有域名与 IP）", "* (All Domains & IPs)"),
                                                is_dark,
                                                theme,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .p_4()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(field_label(
                                                        tr(lang, "默认执行动作", "Default Action"),
                                                        theme,
                                                    ))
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
                                                                    .id("tp-default-act-direct")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if is_direct {
                                                                        green
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, _window, cx| {
                                                                            this.tp_default_action =
                                                                                TransparentAction::Direct;
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(tr(
                                                                        lang,
                                                                        "直接访问 (Direct)",
                                                                        "Direct",
                                                                    )),
                                                            )
                                                            .child(
                                                                div()
                                                                    .id("tp-default-act-proxy")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if !is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(!is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if !is_direct {
                                                                        theme.primary
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, window, cx| {
                                                                            this.tp_default_action =
                                                                                TransparentAction::Proxy;
                                                                            this.sync_proxy_select_items(
                                                                                window, cx,
                                                                            );
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(tr(
                                                                        lang,
                                                                        "走代理 (Proxy)",
                                                                        "Proxy",
                                                                    )),
                                                            ),
                                                    ),
                                            )
                                            .child(if !is_direct {
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_2()
                                                    .child(field_label(
                                                        tr(
                                                            lang,
                                                            "默认代理服务器",
                                                            "Default Proxy Server",
                                                        ),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_2()
                                                            .child(
                                                                div().flex_1().min_w(px(0.)).child(
                                                                    Select::new(
                                                                        &self.tp_default_proxy_select,
                                                                    )
                                                                    .small(),
                                                                ),
                                                            )
                                                            .child(
                                                                Button::new("tp-default-manage-proxy")
                                                                    .small()
                                                                    .label(tr(
                                                                        lang,
                                                                        "管理代理",
                                                                        "Manage Proxies",
                                                                    ))
                                                                    .on_click(cx.listener(
                                                                        move |this, _, window, cx| {
                                                                            this.jump_to_transparent_server(
                                                                                target_server_sel
                                                                                    .clone(),
                                                                                window,
                                                                                cx,
                                                                            );
                                                                        },
                                                                    )),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.5))
                                                            .text_color(theme.muted_foreground)
                                                            .child(proxy_explain),
                                                    )
                                                    .into_any_element()
                                            } else {
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "未命中上方规则的流量默认直接放行。推荐在同时开启「系统代理 (PAC) + 透明代理」时选择此项：浏览器走 PAC 分流，终端或指定 App 按上方透明规则单独转发。",
                                                        "Unmatched connections go direct. Ideal when running System Proxy (PAC) + Transparent Proxy together: browsers follow PAC while selected CLI/apps use custom rules above.",
                                                    ))
                                                    .into_any_element()
                                            }),
                                    ),
                            ),
                    )
            }
            RuleSelection::Custom(sel_id) => {
                let Some((rule_idx, rule)) = self
                    .tp_rules
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.id == *sel_id)
                else {
                    return div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(tr(
                            lang,
                            "请在左侧选择一条规则，或点击「新建」",
                            "Select a rule on the left or click \"New\"",
                        ));
                };

                let rule_enabled = rule.enabled;
                let is_direct = rule.action == TransparentAction::Direct;
                let rule_name_title = rule.display_name(lang);
                let app_chips = rule.apps.clone();
                let host_chips = rule.hosts.clone();
                let target_srv_sel = rule
                    .proxy_id
                    .as_deref()
                    .filter(|id| {
                        *id != BUILTIN_SERVER_ID && self.tp_servers.iter().any(|s| s.id == *id)
                    })
                    .map(|id| ServerSelection::Custom(id.to_string()))
                    .unwrap_or(ServerSelection::BuiltinLocal);
                let pick_prompt = tr(lang, "选择应用程序", "Choose Application");

                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .font_family("Menlo")
                                                    .text_size(px(11.))
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(px(5.))
                                                    .bg(soft_pill_bg(is_dark))
                                                    .text_color(theme.muted_foreground)
                                                    .child(format!("#{}", rule_idx + 1)),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .child(rule_name_title),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "应用与目标主机同时满足（AND）即命中此规则",
                                                "Matches when both Applications and Target Hosts match (AND)",
                                            )),
                                    ),
                            )
                            .child(
                                div().flex_shrink_0().child(
                                    Checkbox::new("tp-edit-rule-enabled")
                                        .small()
                                        .checked(rule_enabled)
                                        .label(tr(lang, "启用规则", "Enabled"))
                                        .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                            if let Some(r) = this.selected_custom_rule_mut() {
                                                r.enabled = *checked;
                                                cx.notify();
                                            }
                                        })),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-custom")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    // Rule Name
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(field_label(tr(lang, "规则名称", "Rule Name"), theme))
                                            .child(Input::new(&self.tp_rule_name_input).small()),
                                    )
                                    // Action + Proxy Server Selection
                                    .child(
                                        div()
                                            .p_3p5()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(field_label(
                                                        tr(lang, "执行动作", "Action"),
                                                        theme,
                                                    ))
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
                                                                    .id("tp-act-direct")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if is_direct {
                                                                        green
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, _window, cx| {
                                                                            if let Some(r) = this
                                                                                .selected_custom_rule_mut()
                                                                            {
                                                                                r.action =
                                                                                    TransparentAction::Direct;
                                                                                cx.notify();
                                                                            }
                                                                        },
                                                                    ))
                                                                    .child(tr(
                                                                        lang,
                                                                        "直接访问 (Direct)",
                                                                        "Direct",
                                                                    )),
                                                            )
                                                            .child(
                                                                div()
                                                                    .id("tp-act-proxy")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if !is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(!is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if !is_direct {
                                                                        theme.primary
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, window, cx| {
                                                                            if let Some(r) = this
                                                                                .selected_custom_rule_mut()
                                                                            {
                                                                                r.action =
                                                                                    TransparentAction::Proxy;
                                                                            }
                                                                            this.sync_proxy_select_items(
                                                                                window, cx,
                                                                            );
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(tr(
                                                                        lang,
                                                                        "走代理 (Proxy)",
                                                                        "Proxy",
                                                                    )),
                                                            ),
                                                    ),
                                            )
                                            .child(if !is_direct {
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        tr(lang, "选择代理服务器", "Proxy Server"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_2()
                                                            .child(
                                                                div().flex_1().min_w(px(0.)).child(
                                                                    Select::new(
                                                                        &self.tp_rule_proxy_select,
                                                                    )
                                                                    .small(),
                                                                ),
                                                            )
                                                            .child(
                                                                Button::new("tp-rule-manage-proxy")
                                                                    .small()
                                                                    .label(tr(
                                                                        lang,
                                                                        "管理代理",
                                                                        "Manage Proxies",
                                                                    ))
                                                                    .on_click(cx.listener(
                                                                        move |this, _, window, cx| {
                                                                            this.jump_to_transparent_server(
                                                                                target_srv_sel
                                                                                    .clone(),
                                                                                window,
                                                                                cx,
                                                                            );
                                                                        },
                                                                    )),
                                                            ),
                                                    )
                                                    .into_any_element()
                                            } else {
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "命中的连接将绕过代理，直接由系统网络访问目标地址。",
                                                        "Matched connections bypass all proxies and connect directly.",
                                                    ))
                                                    .into_any_element()
                                            }),
                                    )
                                    // Applications (In-Box Removable Tag Cards + native macOS .app picker)
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .child(field_label(
                                                        tr(lang, "应用（Applications）", "Applications"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .id("tp-pick-app")
                                                            .cursor_pointer()
                                                            .px_2p5()
                                                            .py_1()
                                                            .rounded(px(6.))
                                                            .bg(soft_pill_bg(is_dark))
                                                            .hover(|s| {
                                                                s.bg(theme.primary.opacity(0.14))
                                                                    .text_color(theme.primary)
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .gap_1()
                                                            .text_size(px(11.5))
                                                            .text_color(theme.foreground)
                                                            .on_click(cx.listener(
                                                                move |_this, _, window, cx| {
                                                                    let receiver = cx
                                                                        .prompt_for_paths(
                                                                            PathPromptOptions {
                                                                                files: true,
                                                                                directories: true,
                                                                                multiple: true,
                                                                                prompt: Some(
                                                                                    pick_prompt
                                                                                        .into(),
                                                                                ),
                                                                            },
                                                                        );
                                                                    cx.spawn_in(
                                                                        window,
                                                                        async move |weak, cx| {
                                                                            let res = receiver.await;
                                                                            let _ = weak.update_in(
                                                                                cx,
                                                                                |this, window, cx| {
                                                                                    if let Ok(Ok(Some(
                                                                                        paths,
                                                                                    ))) = res
                                                                                    {
                                                                                        let picked: Vec<
                                                                                            String,
                                                                                        > = paths
                                                                                            .into_iter()
                                                                                            .filter_map(
                                                                                                |p| {
                                                                                                    p.file_name()
                                                                                                        .map(
                                                                                                            |n| {
                                                                                                                n.to_string_lossy()
                                                                                                                    .to_string()
                                                                                                            },
                                                                                                        )
                                                                                                },
                                                                                            )
                                                                                            .filter(|s| {
                                                                                                !s.is_empty()
                                                                                            })
                                                                                            .collect();
                                                                                        if !picked
                                                                                            .is_empty()
                                                                                        {
                                                                                            this.append_picked_tp_apps(picked, cx);
                                                                                        }
                                                                                    }
                                                                                    restore_window_focus(window, cx);
                                                                                },
                                                                            );
                                                                        },
                                                                    )
                                                                    .detach();
                                                                },
                                                            ))
                                                            .child(
                                                                Icon::new(LucideIcon::FolderOpen)
                                                                    .size(px(11.5)),
                                                            )
                                                            .child(tr(
                                                                lang,
                                                                "选择应用…",
                                                                "Choose App…",
                                                            )),
                                                    ),
                                            )
                                            .child(render_tag_input_box(
                                                "tp-apps-tagbox",
                                                TagKind::App,
                                                &app_chips,
                                                &self.tp_rule_apps_input,
                                                lang,
                                                theme,
                                                window,
                                                cx,
                                                |this, idx, _window, cx| {
                                                    if let Some(r) = this.selected_custom_rule_mut()
                                                        && idx < r.apps.len()
                                                    {
                                                        r.apps.remove(idx);
                                                        cx.notify();
                                                    }
                                                },
                                            ))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "输入进程名、.app 名称或 Bundle ID 后按回车添加卡片；支持 * 通配符，留空匹配所有应用。",
                                                        "Press Enter to add cards. Supports process name, .app, Bundle ID, and * wildcard (blank = all).",
                                                    )),
                                            ),
                                    )
                                    // Target Hosts (In-Box Removable Tag Cards — NO Target Ports!)
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(field_label(
                                                tr(
                                                    lang,
                                                    "目标主机（Target Hosts）",
                                                    "Target Hosts",
                                                ),
                                                theme,
                                            ))
                                            .child(render_tag_input_box(
                                                "tp-hosts-tagbox",
                                                TagKind::Host,
                                                &host_chips,
                                                &self.tp_rule_hosts_input,
                                                lang,
                                                theme,
                                                window,
                                                cx,
                                                |this, idx, _window, cx| {
                                                    if let Some(r) = this.selected_custom_rule_mut()
                                                        && idx < r.hosts.len()
                                                    {
                                                        r.hosts.remove(idx);
                                                        cx.notify();
                                                    }
                                                },
                                            ))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "按回车或逗号/分号生成卡片：支持 * 通配域名、IPv4/IPv6 CIDR、IP 段（1.1.1.1-2.2.2.2）。",
                                                        "Press Enter, comma, or semicolon to add cards: * domain wildcard, CIDR, or IP range (1.1.1.1-2.2.2.2).",
                                                    )),
                                            ),
                                    ),
                            ),
                    )
            }
        }
    }

    fn append_picked_tp_apps(&mut self, picked: Vec<String>, cx: &mut Context<Self>) {
        if let Some(rule) = self.selected_custom_rule_mut() {
            for app in picked {
                commit_tag_tokens(&mut rule.apps, &app);
            }
            cx.notify();
        }
    }

    fn render_servers_view(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let can_del = matches!(self.tp_selected_server, ServerSelection::Custom(_));
        let builtin_ep = self.live_builtin_endpoint_display(cx);
        let builtin_refs = self.server_ref_count(None);
        let builtin_selected = self.tp_selected_server == ServerSelection::BuiltinLocal;
        let total_servers = 1 + self.tp_servers.len();
        let footer_count = match lang {
            AppLanguage::Zh => format!("{total_servers} 个代理"),
            AppLanguage::En => format!("{total_servers} proxies"),
        };

        let mut list_items: Vec<AnyElement> = Vec::with_capacity(total_servers);

        // Built-in undeletable ProxyTap Local Proxy
        let builtin_ref_label = match lang {
            AppLanguage::Zh => format!("{builtin_refs} 条引用"),
            AppLanguage::En => format!("{builtin_refs} refs"),
        };
        list_items.push(
            div()
                .id("tp-srv-builtin")
                .cursor_pointer()
                .px_3()
                .py_2p5()
                .rounded(px(9.))
                .border_1()
                .border_color(if builtin_selected {
                    theme.primary
                } else {
                    soft_border(is_dark)
                })
                .bg(elevated_card_bg(is_dark))
                .when(builtin_selected, |el| el.shadow_xs())
                .when(!builtin_selected, |el| {
                    el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.select_server(ServerSelection::BuiltinLocal, window, cx);
                }))
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    Icon::new(LucideIcon::Lock)
                                        .size(px(12.))
                                        .text_color(theme.muted_foreground),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.foreground)
                                        .truncate()
                                        .child(tr(
                                            lang,
                                            "ProxyTap 本地代理",
                                            "ProxyTap Local Proxy",
                                        )),
                                ),
                        )
                        .child(neutral_tag(tr(lang, "内置", "Built-in"), is_dark, theme)),
                )
                .child(
                    div()
                        .pl(px(18.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .text_size(px(11.))
                        .text_color(theme.muted_foreground)
                        .child(div().font_family("Menlo").truncate().child(builtin_ep))
                        .child(div().flex_shrink_0().child(builtin_ref_label)),
                )
                .into_any_element(),
        );

        // Custom HTTP Proxy servers
        for (idx, srv) in self.tp_servers.iter().enumerate() {
            let srv_id = srv.id.clone();
            let selected = self.tp_selected_server == ServerSelection::Custom(srv.id.clone());
            let refs = self.server_ref_count(Some(srv.id.as_str()));
            let ref_label = match lang {
                AppLanguage::Zh => format!("{refs} 条引用"),
                AppLanguage::En => format!("{refs} refs"),
            };
            list_items.push(
                div()
                    .id(("tp-srv-row", idx))
                    .cursor_pointer()
                    .px_3()
                    .py_2p5()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(if selected {
                        theme.primary
                    } else {
                        soft_border(is_dark)
                    })
                    .bg(elevated_card_bg(is_dark))
                    .when(selected, |el| el.shadow_xs())
                    .when(!selected, |el| {
                        el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_server(ServerSelection::Custom(srv_id.clone()), window, cx);
                    }))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .w(px(6.5))
                                            .h(px(6.5))
                                            .rounded_full()
                                            .flex_shrink_0()
                                            .bg(theme.primary),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(srv.display_name(lang)),
                                    ),
                            )
                            .child(neutral_tag("HTTP", is_dark, theme)),
                    )
                    .child(
                        div()
                            .pl_4()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .child(
                                div()
                                    .font_family("Menlo")
                                    .truncate()
                                    .child(srv.endpoint_summary(lang)),
                            )
                            .child(div().flex_shrink_0().child(ref_label)),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .overflow_hidden()
            // Left Server List
            .child(
                div()
                    .w(px(296.))
                    .flex_shrink_0()
                    .min_h(px(0.))
                    .border_r_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_3()
                            .py_2p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.muted_foreground)
                                    .child(tr(lang, "HTTP 代理服务器", "HTTP Proxy Servers")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(tr(lang, "内置不可删", "Built-in locked")),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-servers-list-scroll")
                            .child(
                                div()
                                    .w_full()
                                    .px_3()
                                    .py_2p5()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .children(list_items),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .h(px(40.))
                            .px_3()
                            .border_t_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-srv-add",
                                            LucideIcon::Plus,
                                            true,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.add_server(window, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-srv-del",
                                            LucideIcon::Minus,
                                            can_del,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_del,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.delete_selected_server(window, cx);
                                                }))
                                            },
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(footer_count),
                            ),
                    ),
            )
            // Right Server Detail
            .child(self.render_server_detail(lang, theme, cx))
            .into_any_element()
    }

    fn render_server_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();

        match &self.tp_selected_server {
            ServerSelection::BuiltinLocal => {
                let endpoint = self.live_builtin_endpoint_display(cx);
                let refs = self.server_ref_count(None);
                let ref_text = match lang {
                    AppLanguage::Zh => format!("被 {refs} 条规则引用"),
                    AppLanguage::En => format!("Referenced by {refs} rules"),
                };
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(LucideIcon::Lock)
                                                    .size(px(14.))
                                                    .text_color(theme.muted_foreground),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .child(tr(
                                                        lang,
                                                        "ProxyTap 本地代理",
                                                        "ProxyTap Local Proxy",
                                                    )),
                                            )
                                            .child(neutral_tag(
                                                tr(lang, "内置", "Built-in"),
                                                is_dark,
                                                theme,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .child(format!("HTTP Proxy · {endpoint}")),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(ref_text),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-srv-detail-builtin")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .child(
                                        div()
                                            .p_4()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(tr(
                                                        lang,
                                                        "自动同步 ProxyTap 本地 HTTP 代理",
                                                        "Automatically Synced with Local HTTP Proxy",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(tr(
                                                        lang,
                                                        "自动跟随「偏好设置 → HTTP 代理」监听端口，并将流量转发至当前选中的 Shadowsocks 服务器。",
                                                        "Follows Preferences → HTTP Proxy listen port automatically and forwards traffic to the active Shadowsocks server.",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .gap_3()
                                                    .child(summary_card(
                                                        tr(lang, "协议类型", "Protocol"),
                                                        "HTTP / HTTPS (CONNECT)",
                                                        is_dark,
                                                        theme,
                                                    ))
                                                    .child(summary_card(
                                                        tr(
                                                            lang,
                                                            "当前监听地址（只读）",
                                                            "Current Endpoint (Read-only)",
                                                        ),
                                                        endpoint,
                                                        is_dark,
                                                        theme,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .pt_1()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w(px(0.))
                                                            .text_size(px(11.5))
                                                            .text_color(theme.muted_foreground)
                                                            .child(tr(
                                                                lang,
                                                                "如需更改监听端口，可切换到「HTTP 代理」标签修改。",
                                                                "Switch to the HTTP Proxy tab to change the listen port.",
                                                            )),
                                                    )
                                                    .child(
                                                        div().flex_shrink_0().child(
                                                            Button::new("tp-goto-http-tab")
                                                                .small()
                                                                .label(tr(
                                                                    lang,
                                                                    "前往 HTTP 代理",
                                                                    "Open HTTP Proxy",
                                                                ))
                                                                .on_click(cx.listener(
                                                                    |this, _, window, cx| {
                                                                        this.select_tab(
                                                                            PrefsTab::Http,
                                                                            window,
                                                                            cx,
                                                                        );
                                                                    },
                                                                )),
                                                        ),
                                                    ),
                                            ),
                                    ),
                            ),
                    )
            }
            ServerSelection::Custom(sel_id) => {
                let Some(srv) = self.tp_servers.iter().find(|s| s.id == *sel_id) else {
                    return div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(tr(
                            lang,
                            "请在左侧选择一个代理服务器",
                            "Select a proxy server",
                        ));
                };
                let refs = self.server_ref_count(Some(srv.id.as_str()));
                let ref_text = match lang {
                    AppLanguage::Zh => format!("被 {refs} 条规则引用"),
                    AppLanguage::En => format!("Referenced by {refs} rules"),
                };
                let fallback_notice = match lang {
                    AppLanguage::Zh => format!(
                        "当前有 {refs} 条规则引用此代理；若删除此代理，相关规则将自动安全回退到「ProxyTap 本地代理」。"
                    ),
                    AppLanguage::En => format!(
                        "{refs} rules currently reference this proxy. Deleting it will safely fall back to ProxyTap Local Proxy."
                    ),
                };
                let auth_enabled = srv.auth_enabled;

                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(srv.display_name(lang)),
                                    )
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .child(format!(
                                                "HTTP Proxy · {}",
                                                srv.endpoint_summary(lang)
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(ref_text),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-srv-detail-custom")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(field_label(
                                                tr(lang, "代理名称", "Proxy Name"),
                                                theme,
                                            ))
                                            .child(Input::new(&self.tp_srv_name_input).small()),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .w(px(118.))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        tr(lang, "协议", "Protocol"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .h(px(28.))
                                                            .px_3()
                                                            .rounded(px(6.))
                                                            .border_1()
                                                            .border_color(soft_border(is_dark))
                                                            .bg(section_card_bg(is_dark))
                                                            .flex()
                                                            .items_center()
                                                            .font_family("Menlo")
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .child("HTTP Proxy"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.))
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        tr(lang, "服务器地址", "Server Host"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        Input::new(&self.tp_srv_host_input).small(),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(90.))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        tr(lang, "端口", "Port"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        Input::new(&self.tp_srv_port_input).small(),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .p_3p5()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                Checkbox::new("tp-srv-auth-cb")
                                                    .small()
                                                    .checked(auth_enabled)
                                                    .label(tr(
                                                        lang,
                                                        "启用基础认证（Proxy-Authorization: Basic）",
                                                        "Enable Basic Authentication (Proxy-Authorization)",
                                                    ))
                                                    .on_click(cx.listener(
                                                        |this, checked: &bool, _window, cx| {
                                                            if let Some(s) =
                                                                this.selected_custom_server_mut()
                                                            {
                                                                s.auth_enabled = *checked;
                                                                cx.notify();
                                                            }
                                                        },
                                                    )),
                                            )
                                            .when(auth_enabled, |el| {
                                                el.child(
                                                    div()
                                                        .flex()
                                                        .gap_3()
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .flex()
                                                                .flex_col()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    tr(lang, "用户名", "Username"),
                                                                    theme,
                                                                ))
                                                                .child(
                                                                    Input::new(
                                                                        &self.tp_srv_user_input,
                                                                    )
                                                                    .small(),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .flex()
                                                                .flex_col()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    tr(lang, "密码", "Password"),
                                                                    theme,
                                                                ))
                                                                .child(
                                                                    Input::new(
                                                                        &self.tp_srv_pass_input,
                                                                    )
                                                                    .small()
                                                                    .mask_toggle(),
                                                                ),
                                                        ),
                                                )
                                            }),
                                    )
                                    .when(refs > 0, |el| {
                                        el.child(
                                            div()
                                                .p_3()
                                                .rounded(px(8.))
                                                .bg(section_card_bg(is_dark))
                                                .text_size(px(11.5))
                                                .text_color(theme.muted_foreground)
                                                .child(fallback_notice),
                                        )
                                    }),
                            ),
                    )
            }
        }
    }
}

pub(super) fn field_label(text: &'static str, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.muted_foreground)
        .child(text)
}

pub(super) fn count_chip(count: usize, is_dark: bool, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .font_family("Menlo")
        .text_size(px(10.5))
        .px_1p5()
        .py_0p5()
        .rounded_full()
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.muted_foreground)
        .child(count.to_string())
}

pub(super) fn neutral_tag(
    text: &'static str,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    div()
        .flex_shrink_0()
        .text_size(px(10.5))
        .px_1p5()
        .py_0p5()
        .rounded(px(5.))
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.muted_foreground)
        .child(text)
}

pub(super) fn hit_badge(text: &'static str, color: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .text_size(px(10.))
        .font_weight(FontWeight::MEDIUM)
        .px_1p5()
        .py_0p5()
        .rounded_full()
        .bg(color.opacity(0.16))
        .text_color(color)
        .child(text)
}

pub(super) fn soft_badge(text: String, color: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .max_w(px(140.))
        .px_2()
        .py_0p5()
        .rounded_full()
        .bg(color.opacity(0.13))
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(color)
        .truncate()
        .child(text)
}

pub(super) fn mono_chip(
    text: impl Into<SharedString>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    div()
        .font_family("Menlo")
        .text_size(px(11.5))
        .px_2p5()
        .py_1()
        .rounded(px(6.))
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.foreground)
        .child(text.into())
}

pub(super) fn summary_card(
    label: &'static str,
    value: impl Into<SharedString>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    div()
        .flex_1()
        .min_w(px(0.))
        .p_3()
        .rounded(px(9.))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(elevated_card_bg(is_dark))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(
            div()
                .font_family("Menlo")
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.foreground)
                .truncate()
                .child(value.into()),
        )
}

pub(super) fn toolbar_icon_btn(
    id: &'static str,
    icon: LucideIcon,
    enabled: bool,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(26.))
        .h(px(26.))
        .rounded(px(6.))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(elevated_card_bg(is_dark))
        .shadow_2xs()
        .flex()
        .items_center()
        .justify_center()
        .text_color(theme.foreground)
        .when(enabled, |el| {
            el.cursor_pointer()
                .hover(|s| s.border_color(theme.primary.opacity(0.6)))
        })
        .when(!enabled, |el| el.opacity(0.35))
        .child(Icon::new(icon).size(px(12.5)))
}

#[cfg(test)]
mod tests {
    use super::{AppLanguage, RuleDraft, TransparentAction, TransparentRule};

    #[test]
    fn rule_draft_roundtrip_preserves_block_action_and_ports() {
        let orig = TransparentRule {
            id: "blk-1".to_string(),
            name: "Block Telemetry".to_string(),
            enabled: true,
            apps: vec!["curl".to_string()],
            hosts: vec!["*.tracker.example".to_string()],
            ports: vec!["443".to_string(), "8000-8080".to_string()],
            action: TransparentAction::Block,
            proxy_id: None,
        };
        let draft = RuleDraft::from_model(orig.clone());
        assert_eq!(draft.action, TransparentAction::Block);
        assert_eq!(draft.ports, orig.ports);
        let roundtripped = draft.to_model(AppLanguage::En);
        assert_eq!(roundtripped.action, TransparentAction::Block);
        assert_eq!(roundtripped.ports, orig.ports);
    }
}
