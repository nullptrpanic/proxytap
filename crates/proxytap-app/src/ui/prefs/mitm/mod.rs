mod ca;
mod rules;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::hover_card::HoverCard;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::{
    CaInfo, CaTrustStatus, HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget,
    HeaderValidationError, HttpRequestPolicy, JsonBodyRewriteAction, JsonPathError, JsonRewriteOp,
    MitmConfig, MitmFlowContext, MitmMatchOrigin, MitmMatchResult, MitmRule, MitmRuleAction,
    UrlRewriteRule, UrlRuleAction, UrlScheme, compute_wildcard_cert_plan, evaluate_mitm,
    evaluate_request_policy, validate_header_action, validate_json_action,
};
use proxytap_transparent::{HostTokenKind, classify_host_token, validate_app_token};
use proxytap_tray::config::AppLanguage;
use uuid::Uuid;

use super::super::tag_input::{
    chips_from_model_tokens, commit_tag_tokens, host_token_error_detail, model_tokens_from_chips,
};
use super::super::theme::{
    danger_color, section_card_bg, segmented_active_bg, segmented_track_bg, soft_border,
    soft_pill_bg, success_color, warning_color,
};
use super::super::tooltip::HoverTooltipExt;
use super::widgets::count_chip;
use super::{PrefsView, subscribe_tag_input};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmSubTab {
    Rules,
    Ca,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlRewriteSubTab {
    ReqHeader,
    RespHeader,
    ReqJson,
    RespJson,
}

pub(super) struct UrlRuleInputs {
    pub host: Entity<InputState>,
    pub path: Entity<InputState>,
    pub _subs: Vec<Subscription>,
}

pub(super) struct RewriteActionInputs {
    pub name: Entity<InputState>,
    pub value: Entity<InputState>,
    pub _subs: Vec<Subscription>,
}

pub(super) struct JsonActionInputs {
    pub path: Entity<InputState>,
    pub value: Entity<InputState>,
    pub _subs: Vec<Subscription>,
}

#[derive(Debug, Clone)]
pub struct UrlRuleDraft {
    pub id: String,
    pub enabled: bool,
    pub scheme: UrlScheme,
    pub host: String,
    pub path: String,
    pub action: UrlRuleAction,
    pub stop_after_match: bool,
    pub header_rewrites: Vec<HeaderRewriteAction>,
    pub json_rewrites: Vec<JsonBodyRewriteAction>,
    pub expanded: bool,
    pub active_tab: UrlRewriteSubTab,
}

impl UrlRuleDraft {
    pub fn from_model(rule: UrlRewriteRule, expanded: bool) -> Self {
        let active_tab = if rule
            .header_rewrites
            .iter()
            .any(|a| a.target == HeaderRewriteTarget::Request)
        {
            UrlRewriteSubTab::ReqHeader
        } else if rule
            .header_rewrites
            .iter()
            .any(|a| a.target == HeaderRewriteTarget::Response)
        {
            UrlRewriteSubTab::RespHeader
        } else if rule
            .json_rewrites
            .iter()
            .any(|a| a.target == HeaderRewriteTarget::Request)
        {
            UrlRewriteSubTab::ReqJson
        } else if rule
            .json_rewrites
            .iter()
            .any(|a| a.target == HeaderRewriteTarget::Response)
        {
            UrlRewriteSubTab::RespJson
        } else {
            UrlRewriteSubTab::ReqHeader
        };
        Self {
            id: rule.id,
            enabled: rule.enabled,
            scheme: rule.scheme,
            host: rule.host,
            path: rule.path,
            action: rule.action,
            stop_after_match: rule.stop_after_match,
            header_rewrites: rule.header_rewrites,
            json_rewrites: rule.json_rewrites,
            expanded,
            active_tab,
        }
    }

    pub fn formatted_url(&self) -> String {
        let host = self.host.trim();
        let path = self.path.trim();
        let path_display = if path.is_empty() {
            if host.is_empty() {
                String::new()
            } else {
                "/".to_string()
            }
        } else if path == "*" {
            "/*".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        format!("{}://{}{}", self.scheme.as_str(), host, path_display)
    }

    pub fn active_rewrite_count(&self) -> usize {
        if self.action == UrlRuleAction::Block {
            return 0;
        }
        self.header_rewrites
            .iter()
            .filter(|a| a.is_active_and_valid())
            .count()
            + self
                .json_rewrites
                .iter()
                .filter(|a| a.is_active_and_valid())
                .count()
    }

    pub fn to_model(&self) -> UrlRewriteRule {
        UrlRewriteRule {
            id: self.id.clone(),
            enabled: self.enabled,
            scheme: self.scheme,
            host: self.host.trim().to_string(),
            path: self.path.trim().to_string(),
            action: self.action,
            stop_after_match: self.action == UrlRuleAction::Rewrite && self.stop_after_match,
            header_rewrites: self
                .header_rewrites
                .iter()
                .map(|a| HeaderRewriteAction {
                    id: a.id.clone(),
                    enabled: a.enabled,
                    target: a.target,
                    op: a.op,
                    name: a.name.trim().to_string(),
                    value: a.value.clone(),
                })
                .collect(),
            json_rewrites: self
                .json_rewrites
                .iter()
                .map(|a| JsonBodyRewriteAction {
                    id: a.id.clone(),
                    enabled: a.enabled,
                    target: a.target,
                    op: a.op,
                    path: a.path.trim().to_string(),
                    value: a.value.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MitmRuleDraft {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub apps: Vec<String>,
    pub action: MitmRuleAction,
    pub url_rules: Vec<UrlRuleDraft>,
}

impl MitmRuleDraft {
    pub fn from_model(rule: MitmRule) -> Self {
        let effective = rule.effective_url_rules().into_owned();
        let url_rules = if effective.is_empty() {
            vec![UrlRuleDraft::from_model(
                UrlRewriteRule {
                    id: format!("url-{}", Uuid::new_v4()),
                    enabled: true,
                    scheme: UrlScheme::Any,
                    host: "*".to_string(),
                    path: "/*".to_string(),
                    action: UrlRuleAction::Rewrite,
                    stop_after_match: false,
                    header_rewrites: Vec::new(),
                    json_rewrites: Vec::new(),
                },
                true,
            )]
        } else {
            effective
                .into_iter()
                .enumerate()
                .map(|(idx, u)| UrlRuleDraft::from_model(u, idx == 0))
                .collect()
        };
        Self {
            id: rule.id,
            name: rule.name,
            enabled: rule.enabled,
            apps: chips_from_model_tokens(rule.apps),
            action: rule.action,
            url_rules,
        }
    }

    pub fn display_name(&self, lang: AppLanguage) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            t!(lang, "prefs.mitm.untitled_rule").to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn active_rewrite_count(&self) -> usize {
        self.url_rules
            .iter()
            .filter(|u| u.enabled)
            .map(UrlRuleDraft::active_rewrite_count)
            .sum()
    }

    pub fn active_block_count(&self) -> usize {
        self.url_rules
            .iter()
            .filter(|u| u.enabled && u.action == UrlRuleAction::Block)
            .count()
    }

    pub fn url_summary(&self) -> String {
        if self.url_rules.is_empty() {
            return "*".to_string();
        }
        let first = self.url_rules[0].formatted_url();
        if self.url_rules.len() == 1 {
            first
        } else {
            format!("{first} +{}", self.url_rules.len() - 1)
        }
    }

    pub fn to_model(&self, lang: AppLanguage) -> MitmRule {
        MitmRule {
            id: self.id.clone(),
            name: self.display_name(lang),
            enabled: self.enabled,
            apps: model_tokens_from_chips(&self.apps),
            hosts: Vec::new(),
            action: self.action,
            url_rules: self.url_rules.iter().map(UrlRuleDraft::to_model).collect(),
            header_rewrites: Vec::new(),
        }
    }
}

pub(super) struct MitmRuleSimulation {
    pub(super) is_plain_http: bool,
    pub(super) mitm: MitmMatchResult,
    pub(super) cert_cn: Option<String>,
    pub(super) policy: HttpRequestPolicy,
}

pub(super) struct MitmPrefsState {
    pub(super) sub_tab: MitmSubTab,
    pub(super) enabled: bool,
    pub(super) show_tester: bool,
    pub(super) rules: Vec<MitmRuleDraft>,
    pub(super) selected_rule_id: Option<String>,
    pub(super) search_input: Entity<InputState>,
    pub(super) test_app_input: Entity<InputState>,
    pub(super) test_host_input: Entity<InputState>,
    pub(super) rule_name_input: Entity<InputState>,
    pub(super) rule_apps_input: Entity<InputState>,
    pub(super) url_inputs: HashMap<String, UrlRuleInputs>,
    pub(super) rewrite_inputs: HashMap<(String, String), RewriteActionInputs>,
    pub(super) json_inputs: HashMap<(String, String), JsonActionInputs>,
    pub(super) ca_info: Option<CaInfo>,
    pub(super) ca_busy: bool,
    pub(super) syncing_inputs: bool,
}

impl MitmPrefsState {
    pub(super) fn new(
        initial_lang: AppLanguage,
        subscriptions: &mut Vec<Subscription>,
        window: &mut Window,
        cx: &mut Context<PrefsView>,
    ) -> Self {
        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.mitm.placeholder.search"))
        });
        let test_app_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.mitm.placeholder.test_app"));
            s.set_value("Google Chrome", window, cx);
            s
        });
        let test_host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.mitm.placeholder.test_target"));
            s.set_value("https://www.baidu.com/", window, cx);
            s
        });
        let rule_name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.mitm.placeholder.rule_name"))
        });
        let rule_apps_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(initial_lang, "prefs.mitm.placeholder.rule_apps"))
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
                if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                    let val = input.read(cx).value().to_string();
                    if let Some(rule) = this.selected_mitm_rule_mut() {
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
            |this| this.mitm.syncing_inputs,
            |this, v| this.mitm.syncing_inputs = v,
            |this| this.selected_mitm_rule_mut().map(|r| &mut r.apps),
        ));

        Self {
            sub_tab: MitmSubTab::Rules,
            enabled: false,
            show_tester: false,
            rules: Vec::new(),
            selected_rule_id: None,
            search_input,
            test_app_input,
            test_host_input,
            rule_name_input,
            rule_apps_input,
            url_inputs: HashMap::new(),
            rewrite_inputs: HashMap::new(),
            json_inputs: HashMap::new(),
            ca_info: None,
            ca_busy: false,
            syncing_inputs: false,
        }
    }
}

impl PrefsView {
    pub(super) fn is_mitm_ca_trusted(&self) -> bool {
        matches!(
            self.mitm.ca_info.as_ref().map(|i| i.trust_status),
            Some(CaTrustStatus::Trusted)
        )
    }

    pub(super) fn selected_mitm_rule_index(&self) -> Option<usize> {
        let id = self.mitm.selected_rule_id.as_deref()?;
        self.mitm.rules.iter().position(|r| r.id == id)
    }

    pub(super) fn selected_mitm_rule_mut(&mut self) -> Option<&mut MitmRuleDraft> {
        let idx = self.selected_mitm_rule_index()?;
        self.mitm.rules.get_mut(idx)
    }

    pub(super) fn flush_selected_mitm_rule_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pending_name = self.mitm.rule_name_input.read(cx).value().to_string();
        let pending_apps = self.mitm.rule_apps_input.read(cx).value().to_string();
        let url_vals: Vec<(String, String, String)> = self
            .mitm
            .url_inputs
            .iter()
            .map(|(uid, inp)| {
                (
                    uid.clone(),
                    inp.host.read(cx).value().to_string(),
                    inp.path.read(cx).value().to_string(),
                )
            })
            .collect();
        let rewrite_vals: Vec<((String, String), String, String)> = self
            .mitm
            .rewrite_inputs
            .iter()
            .map(|(key, inp)| {
                (
                    key.clone(),
                    inp.name.read(cx).value().to_string(),
                    inp.value.read(cx).value().to_string(),
                )
            })
            .collect();
        let json_vals: Vec<((String, String), String, String)> = self
            .mitm
            .json_inputs
            .iter()
            .map(|(key, inp)| {
                (
                    key.clone(),
                    inp.path.read(cx).value().to_string(),
                    inp.value.read(cx).value().to_string(),
                )
            })
            .collect();

        if let Some(idx) = self.selected_mitm_rule_index()
            && let Some(rule) = self.mitm.rules.get_mut(idx)
        {
            rule.name = pending_name;
            commit_tag_tokens(&mut rule.apps, &pending_apps);
            for (uid, host, path) in url_vals {
                if let Some(u) = rule.url_rules.iter_mut().find(|u| u.id == uid) {
                    u.host = host;
                    u.path = path;
                }
            }
            for ((uid, aid), hname, hval) in rewrite_vals {
                if let Some(u) = rule.url_rules.iter_mut().find(|u| u.id == uid)
                    && let Some(act) = u.header_rewrites.iter_mut().find(|a| a.id == aid)
                {
                    act.name = hname;
                    act.value = hval;
                }
            }
            for ((uid, jid), jpath, jval) in json_vals {
                if let Some(u) = rule.url_rules.iter_mut().find(|u| u.id == uid)
                    && let Some(act) = u.json_rewrites.iter_mut().find(|a| a.id == jid)
                {
                    act.path = jpath;
                    act.value = jval;
                }
            }
        }

        let prev = self.mitm.syncing_inputs;
        self.mitm.syncing_inputs = true;
        if !pending_apps.is_empty() {
            self.mitm
                .rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.mitm.syncing_inputs = prev;
    }

    pub(super) fn sync_selected_mitm_url_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.language;
        let url_rules: Vec<UrlRuleDraft> = self
            .selected_mitm_rule_index()
            .and_then(|i| self.mitm.rules.get(i))
            .map(|r| r.url_rules.clone())
            .unwrap_or_default();

        let keep_url_ids: HashSet<&str> = url_rules.iter().map(|u| u.id.as_str()).collect();
        self.mitm
            .url_inputs
            .retain(|id, _| keep_url_ids.contains(id.as_str()));

        let keep_hdr_ids: HashSet<(&str, &str)> = url_rules
            .iter()
            .flat_map(|u| {
                u.header_rewrites
                    .iter()
                    .map(move |a| (u.id.as_str(), a.id.as_str()))
            })
            .collect();
        self.mitm
            .rewrite_inputs
            .retain(|(uid, aid), _| keep_hdr_ids.contains(&(uid.as_str(), aid.as_str())));

        let keep_json_ids: HashSet<(&str, &str)> = url_rules
            .iter()
            .flat_map(|u| {
                u.json_rewrites
                    .iter()
                    .map(move |a| (u.id.as_str(), a.id.as_str()))
            })
            .collect();
        self.mitm
            .json_inputs
            .retain(|(uid, jid), _| keep_json_ids.contains(&(uid.as_str(), jid.as_str())));

        let prev = self.mitm.syncing_inputs;
        self.mitm.syncing_inputs = true;

        for u in url_rules {
            if !self.mitm.url_inputs.contains_key(&u.id) {
                let init_host = u.host.clone();
                let init_path = u.path.clone();
                let host_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx)
                        .placeholder(t!(lang, "prefs.mitm.rules.placeholder_host"));
                    s.set_value(init_host, window, cx);
                    s
                });
                let path_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx)
                        .placeholder(t!(lang, "prefs.mitm.rules.placeholder_path"));
                    s.set_value(init_path, window, cx);
                    s
                });

                let uid_host = u.id.clone();
                let sub_host = cx.subscribe_in(
                    &host_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|x| x.id == uid_host)
                            {
                                ur.host = val;
                                cx.notify();
                            }
                        }
                    },
                );
                let uid_path = u.id.clone();
                let sub_path = cx.subscribe_in(
                    &path_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|x| x.id == uid_path)
                            {
                                ur.path = val;
                                cx.notify();
                            }
                        }
                    },
                );
                self.mitm.url_inputs.insert(
                    u.id.clone(),
                    UrlRuleInputs {
                        host: host_input,
                        path: path_input,
                        _subs: vec![sub_host, sub_path],
                    },
                );
            }

            for act in u.header_rewrites {
                let key = (u.id.clone(), act.id.clone());
                if self.mitm.rewrite_inputs.contains_key(&key) {
                    continue;
                }
                let init_name = act.name.clone();
                let init_val = act.value.clone();
                let val_ph = rewrite_value_placeholder(act.op, lang);
                let name_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx)
                        .placeholder(t!(lang, "prefs.mitm.placeholder.header_name"));
                    s.set_value(init_name, window, cx);
                    s
                });
                let value_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx).placeholder(val_ph);
                    s.set_value(init_val, window, cx);
                    s
                });

                let uid_name = u.id.clone();
                let aid_name = act.id.clone();
                let sub_name = cx.subscribe_in(
                    &name_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|ur| ur.id == uid_name)
                                && let Some(a) =
                                    ur.header_rewrites.iter_mut().find(|a| a.id == aid_name)
                            {
                                a.name = val;
                                cx.notify();
                            }
                        }
                    },
                );
                let uid_val = u.id.clone();
                let aid_val = act.id.clone();
                let sub_val = cx.subscribe_in(
                    &value_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|ur| ur.id == uid_val)
                                && let Some(a) =
                                    ur.header_rewrites.iter_mut().find(|a| a.id == aid_val)
                            {
                                a.value = val;
                                cx.notify();
                            }
                        }
                    },
                );

                self.mitm.rewrite_inputs.insert(
                    key,
                    RewriteActionInputs {
                        name: name_input,
                        value: value_input,
                        _subs: vec![sub_name, sub_val],
                    },
                );
            }

            for jact in u.json_rewrites {
                let key = (u.id.clone(), jact.id.clone());
                if self.mitm.json_inputs.contains_key(&key) {
                    continue;
                }
                let init_path = jact.path.clone();
                let init_val = jact.value.clone();
                let val_ph = json_value_placeholder(jact.op, lang);
                let path_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx)
                        .placeholder(t!(lang, "prefs.mitm.json.placeholder_path"));
                    s.set_value(init_path, window, cx);
                    s
                });
                let value_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx).placeholder(val_ph);
                    s.set_value(init_val, window, cx);
                    s
                });

                let uid_jpath = u.id.clone();
                let jid_path = jact.id.clone();
                let sub_path = cx.subscribe_in(
                    &path_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|ur| ur.id == uid_jpath)
                                && let Some(a) =
                                    ur.json_rewrites.iter_mut().find(|a| a.id == jid_path)
                            {
                                a.path = val;
                                cx.notify();
                            }
                        }
                    },
                );
                let uid_jval = u.id.clone();
                let jid_val = jact.id.clone();
                let sub_val = cx.subscribe_in(
                    &value_input,
                    window,
                    move |this, input, event: &InputEvent, _window, cx| {
                        if matches!(event, InputEvent::Change) && !this.mitm.syncing_inputs {
                            let val = input.read(cx).value().to_string();
                            if let Some(rule) = this.selected_mitm_rule_mut()
                                && let Some(ur) =
                                    rule.url_rules.iter_mut().find(|ur| ur.id == uid_jval)
                                && let Some(a) =
                                    ur.json_rewrites.iter_mut().find(|a| a.id == jid_val)
                            {
                                a.value = val;
                                cx.notify();
                            }
                        }
                    },
                );

                self.mitm.json_inputs.insert(
                    key,
                    JsonActionInputs {
                        path: path_input,
                        value: value_input,
                        _subs: vec![sub_path, sub_val],
                    },
                );
            }
        }

        self.mitm.syncing_inputs = prev;
    }

    pub(super) fn add_url_rule_to_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(rule) = self.selected_mitm_rule_mut() {
            rule.url_rules.push(UrlRuleDraft {
                id: format!("url-{}", Uuid::new_v4()),
                enabled: true,
                scheme: UrlScheme::Any,
                host: String::new(),
                path: String::new(),
                action: UrlRuleAction::Rewrite,
                stop_after_match: false,
                header_rewrites: Vec::new(),
                json_rewrites: Vec::new(),
                expanded: true,
                active_tab: UrlRewriteSubTab::ReqHeader,
            });
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn remove_url_rule_from_selected(
        &mut self,
        url_rule_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut() {
            if rule.url_rules.len() <= 1 {
                return;
            }
            rule.url_rules.retain(|u| u.id != url_rule_id);
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn move_url_rule_in_selected(
        &mut self,
        url_rule_id: &str,
        delta: isize,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(idx) = rule.url_rules.iter().position(|u| u.id == url_rule_id)
        {
            let target = idx as isize + delta;
            if target >= 0 && (target as usize) < rule.url_rules.len() {
                rule.url_rules.swap(idx, target as usize);
                cx.notify();
            }
        }
    }

    pub(super) fn add_header_rewrite_to_url_rule(
        &mut self,
        url_rule_id: &str,
        target: HeaderRewriteTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
        {
            ur.header_rewrites.push(HeaderRewriteAction {
                id: format!("rw-{}", Uuid::new_v4()),
                enabled: true,
                target,
                op: HeaderRewriteOp::Set,
                name: String::new(),
                value: String::new(),
            });
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn remove_header_rewrite_action(
        &mut self,
        url_rule_id: &str,
        action_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
        {
            ur.header_rewrites.retain(|a| a.id != action_id);
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn add_json_rewrite_to_url_rule(
        &mut self,
        url_rule_id: &str,
        target: HeaderRewriteTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
        {
            ur.json_rewrites.push(JsonBodyRewriteAction {
                id: format!("jr-{}", Uuid::new_v4()),
                enabled: true,
                target,
                op: JsonRewriteOp::Edit,
                path: String::new(),
                value: String::new(),
            });
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn remove_json_rewrite_action(
        &mut self,
        url_rule_id: &str,
        action_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
        {
            ur.json_rewrites.retain(|a| a.id != action_id);
            self.sync_selected_mitm_url_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn load_selected_mitm_rule_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.mitm.syncing_inputs;
        self.mitm.syncing_inputs = true;

        let current = self
            .selected_mitm_rule_index()
            .and_then(|i| self.mitm.rules.get(i))
            .cloned();
        if let Some(rule) = current {
            self.mitm
                .rule_name_input
                .update(cx, |s, cx| s.set_value(rule.name, window, cx));
            self.mitm
                .rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }

        self.mitm.syncing_inputs = prev;
        self.mitm.url_inputs.clear();
        self.mitm.rewrite_inputs.clear();
        self.mitm.json_inputs.clear();
        self.sync_selected_mitm_url_inputs(window, cx);
    }

    fn select_mitm_rule(&mut self, rule_id: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm.selected_rule_id.as_deref() == Some(rule_id.as_str()) {
            return;
        }
        self.flush_selected_mitm_rule_inputs(window, cx);
        self.mitm.selected_rule_id = Some(rule_id);
        self.load_selected_mitm_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn add_mitm_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_mitm_rule_inputs(window, cx);
        let lang = self.language;
        let num = self.mitm.rules.len() + 1;
        let id = format!("mitm-{}", Uuid::new_v4());
        let name = tf!(lang, "prefs.mitm.new_rule_name", num = num);
        // Insert before a trailing catch-all (`*` host + `/*` path + empty apps) card if present.
        let insert_idx = self
            .mitm
            .rules
            .last()
            .filter(|last| {
                last.apps.is_empty()
                    && last.url_rules.len() == 1
                    && last.url_rules[0].host.trim() == "*"
                    && matches!(last.url_rules[0].path.trim(), "*" | "/*")
            })
            .map(|_| self.mitm.rules.len() - 1)
            .unwrap_or(self.mitm.rules.len());
        self.mitm.rules.insert(
            insert_idx,
            MitmRuleDraft {
                id: id.clone(),
                name,
                enabled: true,
                apps: Vec::new(),
                action: MitmRuleAction::Decrypt,
                url_rules: vec![UrlRuleDraft {
                    id: format!("url-{}", Uuid::new_v4()),
                    enabled: true,
                    scheme: UrlScheme::Any,
                    host: "*.example.com".to_string(),
                    path: "/*".to_string(),
                    action: UrlRuleAction::Rewrite,
                    stop_after_match: false,
                    header_rewrites: Vec::new(),
                    json_rewrites: Vec::new(),
                    expanded: true,
                    active_tab: UrlRewriteSubTab::ReqHeader,
                }],
            },
        );
        self.mitm.selected_rule_id = Some(id);
        self.load_selected_mitm_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_mitm_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_mitm_rule_index() else {
            return;
        };
        self.mitm.rules.remove(idx);
        self.mitm.selected_rule_id = if self.mitm.rules.is_empty() {
            None
        } else {
            let next_idx = idx.min(self.mitm.rules.len() - 1);
            Some(self.mitm.rules[next_idx].id.clone())
        };
        self.load_selected_mitm_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn move_selected_mitm_rule(
        &mut self,
        delta: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(idx) = self.selected_mitm_rule_index() else {
            return;
        };
        let target = idx as isize + delta;
        if target < 0 || target as usize >= self.mitm.rules.len() {
            return;
        }
        self.flush_selected_mitm_rule_inputs(window, cx);
        self.mitm.rules.swap(idx, target as usize);
        cx.notify();
    }

    fn append_picked_mitm_apps(&mut self, picked: Vec<String>, cx: &mut Context<Self>) {
        if let Some(rule) = self.selected_mitm_rule_mut() {
            for app in picked {
                commit_tag_tokens(&mut rule.apps, &app);
            }
            cx.notify();
        }
    }

    pub(super) fn build_preview_mitm_config(&self, lang: AppLanguage) -> MitmConfig {
        MitmConfig {
            enabled: self.mitm.enabled,
            rules: self.mitm.rules.iter().map(|r| r.to_model(lang)).collect(),
            rules_initialized: true,
        }
    }

    pub(super) fn build_validated_mitm_payload(
        &self,
        lang: AppLanguage,
    ) -> Result<MitmConfig, String> {
        let mut rules = Vec::with_capacity(self.mitm.rules.len());
        for (idx, rule) in self.mitm.rules.iter().enumerate() {
            let label = rule.display_name(lang);
            for app_tok in &rule.apps {
                if let Err(err) = validate_app_token(app_tok) {
                    let reason = host_token_error_detail(HostTokenKind::Invalid(err), lang);
                    return Err(tf!(
                        lang,
                        "prefs.mitm.err.rule_app_invalid",
                        num = idx + 1,
                        label = label,
                        token = app_tok,
                        reason = reason
                    ));
                }
            }
            for u in &rule.url_rules {
                let host_tok = u.host.trim();
                if host_tok.is_empty() {
                    if u.enabled {
                        return Err(tf!(
                            lang,
                            "prefs.mitm.err.rule_url_host_empty",
                            num = idx + 1,
                            label = label
                        ));
                    }
                    continue;
                }
                if let Some(kind) = classify_host_token(host_tok)
                    && !kind.is_valid()
                {
                    let reason = host_token_error_detail(kind, lang);
                    return Err(tf!(
                        lang,
                        "prefs.mitm.err.rule_host_invalid",
                        num = idx + 1,
                        label = label,
                        token = host_tok,
                        reason = reason
                    ));
                }
                if !u.enabled || u.action == UrlRuleAction::Block {
                    continue;
                }
                for action in &u.header_rewrites {
                    if !action.enabled {
                        continue;
                    }
                    if let Err(err) = validate_header_action(action) {
                        return Err(format_header_validation_error(idx + 1, &label, err, lang));
                    }
                }
                for jact in &u.json_rewrites {
                    if !jact.enabled {
                        continue;
                    }
                    if let Err(err) = validate_json_action(jact) {
                        let detail = format_inline_json_error(err, lang);
                        return Err(tf!(
                            lang,
                            "prefs.mitm.err.rule_json_invalid",
                            num = idx + 1,
                            label = label,
                            detail = detail
                        ));
                    }
                }
            }
            rules.push(rule.to_model(lang));
        }
        Ok(MitmConfig {
            enabled: self.mitm.enabled,
            rules,
            rules_initialized: true,
        })
    }

    fn simulate_mitm_match(&self, cx: &App) -> MitmRuleSimulation {
        let lang = self.language;
        let cfg = self.build_preview_mitm_config(lang);

        let raw_app = self.mitm.test_app_input.read(cx).value().trim().to_string();
        let mut app_identities = Vec::new();
        if !raw_app.is_empty() {
            app_identities.push(raw_app.clone());
            if let Some(stripped) = raw_app.strip_suffix(".app")
                && !stripped.is_empty()
            {
                app_identities.push(stripped.to_string());
            }
        }

        let raw_input = self
            .mitm
            .test_host_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let (is_plain_http, effective_host, path_and_query) =
            parse_test_scheme_host_path(&raw_input);
        let stripped_host = effective_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&effective_host);
        let (hostname, remote_ip) = if stripped_host.parse::<IpAddr>().is_ok() {
            (None, Some(stripped_host.to_string()))
        } else {
            (Some(effective_host.clone()), None)
        };

        let flow = MitmFlowContext {
            pid: None,
            verified_self_component: false,
            app_identities,
            hostname,
            remote_ip,
            enforce_app_filter: !raw_app.is_empty(),
        };
        let scheme = if is_plain_http { "http" } else { "https" };
        let mitm = evaluate_mitm(&cfg, &flow, 0);
        let ca_trusted = self.is_mitm_ca_trusted();
        let policy = if !is_plain_http && (!mitm.decrypt || !ca_trusted) {
            HttpRequestPolicy::default()
        } else {
            evaluate_request_policy(&cfg, &flow, scheme, &path_and_query, 0)
        };
        let cert_cn = (!is_plain_http && mitm.decrypt && ca_trusted)
            .then(|| compute_wildcard_cert_plan(&effective_host).common_name);

        MitmRuleSimulation {
            is_plain_http,
            mitm,
            cert_cn,
            policy,
        }
    }

    pub(super) fn render_mitm_tab(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let is_rules = self.mitm.sub_tab == MitmSubTab::Rules;
        let ca_trusted = self.is_mitm_ca_trusted();
        let sim_result = self.mitm.show_tester.then(|| self.simulate_mitm_match(cx));
        let status_hover_text = if self.mitm.enabled {
            t!(lang, "prefs.mitm.status.mitm_on_hover")
        } else {
            t!(lang, "prefs.mitm.status.mitm_off_hover")
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_hidden()
            // Sub-header strip: Segmented Switch (Rules | Root CA) + Master Status (with HoverCard) + Tester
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
                                    .id("mitm-subtab-rules")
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
                                        this.mitm.sub_tab = MitmSubTab::Rules;
                                        cx.notify();
                                    }))
                                    .child(t!(lang, "prefs.mitm.subtab.rules"))
                                    .child(count_chip(self.mitm.rules.len(), is_dark, theme)),
                            )
                            .child(
                                div()
                                    .id("mitm-subtab-ca")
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
                                        this.flush_selected_mitm_rule_inputs(window, cx);
                                        this.mitm.sub_tab = MitmSubTab::Ca;
                                        this.refresh_mitm_ca_info_async(window, cx);
                                        cx.notify();
                                    }))
                                    .child(t!(lang, "prefs.mitm.subtab.ca"))
                                    .child(
                                        div()
                                            .w(px(6.5))
                                            .h(px(6.5))
                                            .rounded_full()
                                            .bg(if ca_trusted { green } else { amber }),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                HoverCard::new("mitm-master-status-hover")
                                    .anchor(Anchor::TopRight)
                                    .open_delay(Duration::from_millis(120))
                                    .close_delay(Duration::from_millis(260))
                                    .trigger(
                                        div()
                                            .px_2p5()
                                            .py_1()
                                            .rounded(px(7.))
                                            .bg(if self.mitm.enabled {
                                                green.opacity(0.14)
                                            } else {
                                                soft_pill_bg(is_dark)
                                            })
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if self.mitm.enabled {
                                                green
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(
                                                if self.mitm.enabled {
                                                    green
                                                } else {
                                                    theme.muted_foreground.opacity(0.6)
                                                },
                                            ))
                                            .child(if self.mitm.enabled {
                                                t!(lang, "prefs.mitm.status.enabled_in_tray")
                                            } else {
                                                t!(lang, "prefs.mitm.status.off_in_tray")
                                            }),
                                    )
                                    .content({
                                        let fg = theme.foreground;
                                        move |_, _, _| {
                                            div()
                                                .w(px(290.))
                                                .p_2p5()
                                                .text_xs()
                                                .text_color(fg)
                                                .child(status_hover_text)
                                        }
                                    }),
                            )
                            .child(
                                div()
                                    .id("mitm-toggle-tester")
                                    .cursor_pointer()
                                    .px_2p5()
                                    .py_1()
                                    .rounded(px(7.))
                                    .bg(if self.mitm.show_tester {
                                        theme.primary.opacity(0.12)
                                    } else {
                                        soft_pill_bg(is_dark)
                                    })
                                    .hover(|s| s.bg(theme.primary.opacity(0.16)))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(if self.mitm.show_tester {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if self.mitm.show_tester {
                                        theme.primary
                                    } else {
                                        theme.foreground
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.mitm.show_tester = !this.mitm.show_tester;
                                        cx.notify();
                                    }))
                                    .child(Icon::new(LucideIcon::FlaskConical).size(px(12.5)))
                                    .child(t!(lang, "prefs.mitm.tester.title")),
                            ),
                    ),
            )
            // Collapsible Unified URL Rule Tester Bar (Decryption + Block + Header & JSON Rewrite)
            .when_some(sim_result.as_ref(), |el, sim| {
                el.child(self.render_mitm_tester_bar(sim, ca_trusted, lang, theme))
            })
            // Active Sub-Tab Body
            .child(if is_rules {
                self.render_mitm_rules_view(
                    sim_result.as_ref(),
                    ca_trusted,
                    lang,
                    theme,
                    window,
                    cx,
                )
            } else {
                self.render_mitm_ca_view(lang, theme, cx)
            })
            .into_any_element()
    }

    fn render_mitm_tester_bar(
        &self,
        sim: &MitmRuleSimulation,
        ca_trusted: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let red = danger_color(is_dark);

        let matched_name = if let (Some(idx), Some(name)) = (
            sim.policy.matched_rule_index,
            sim.policy.matched_rule_name.as_deref(),
        ) {
            format!("#{} {name}", idx + 1)
        } else if sim.is_plain_http {
            match &sim.mitm.origin {
                MitmMatchOrigin::SelfProcess => {
                    t!(lang, "prefs.mitm.tester.self_process").to_string()
                }
                _ => t!(lang, "prefs.mitm.tester.no_rewrite_match").to_string(),
            }
        } else {
            match &sim.mitm.origin {
                MitmMatchOrigin::Disabled => t!(lang, "prefs.mitm.tester.master_off").to_string(),
                MitmMatchOrigin::SelfProcess => {
                    t!(lang, "prefs.mitm.tester.self_process").to_string()
                }
                MitmMatchOrigin::CustomRule { index, name, .. } => format!("#{} {name}", index + 1),
                MitmMatchOrigin::NoMatch => t!(lang, "prefs.mitm.tester.no_rule_match").to_string(),
            }
        };

        let hit_label = tf!(
            lang,
            "prefs.transparent.tester.hit_rule",
            name = matched_name
        );

        let effective_active = if sim.is_plain_http {
            !sim.policy.is_empty()
        } else {
            sim.mitm.decrypt && ca_trusted && !sim.policy.is_empty()
        };
        let is_blocked = effective_active && sim.policy.blocked;

        let status_badge = if is_blocked {
            div()
                .flex_shrink_0()
                .px_2()
                .py_0p5()
                .rounded_full()
                .bg(red.opacity(0.16))
                .flex()
                .items_center()
                .gap_1()
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(red)
                .child(Icon::new(LucideIcon::Ban).size(px(10.5)))
                .child(if sim.is_plain_http {
                    t!(lang, "prefs.mitm.tester.plain_http_block")
                } else {
                    t!(lang, "prefs.mitm.tester.https_decrypt_block")
                })
                .into_any_element()
        } else if sim.is_plain_http {
            div()
                .flex_shrink_0()
                .px_2()
                .py_0p5()
                .rounded_full()
                .bg(theme.primary.opacity(0.14))
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.primary)
                .child(if effective_active {
                    t!(lang, "prefs.mitm.tester.plain_http_rewrite")
                } else {
                    t!(lang, "prefs.mitm.tester.plain_http_passthrough")
                })
                .into_any_element()
        } else if sim.mitm.decrypt && ca_trusted {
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
                .child(if effective_active {
                    t!(lang, "prefs.mitm.tester.https_decrypt_rewrite")
                } else {
                    t!(lang, "prefs.mitm.tester.https_decrypt")
                })
                .into_any_element()
        } else {
            div()
                .flex_shrink_0()
                .px_2()
                .py_0p5()
                .rounded_full()
                .bg(green.opacity(0.13))
                .flex()
                .items_center()
                .gap_1()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(green)
                .child(Icon::new(LucideIcon::Lock).size(px(10.5)))
                .child(if !self.mitm.enabled {
                    t!(lang, "prefs.mitm.tester.mitm_off_bypass")
                } else if !ca_trusted {
                    t!(lang, "prefs.mitm.tester.ca_untrusted_bypass")
                } else {
                    t!(lang, "prefs.mitm.tester.https_bypass")
                })
                .into_any_element()
        };

        let mut op_badges: Vec<AnyElement> = Vec::new();
        if effective_active && !is_blocked {
            for (prefix, ops) in [
                ("Req Hdr", &sim.policy.request_ops),
                ("Resp Hdr", &sim.policy.response_ops),
            ] {
                for op in ops {
                    let (tag, color) = match op.op {
                        HeaderRewriteOp::Set => ("SET", theme.primary),
                        HeaderRewriteOp::Replace => ("EDIT", amber),
                        HeaderRewriteOp::Append => ("APPEND", green),
                        HeaderRewriteOp::Remove => ("DEL", red),
                    };
                    let desc = if op.op == HeaderRewriteOp::Remove {
                        format!("{prefix} · {tag} {}", op.name)
                    } else {
                        let val_preview = if op.value.is_empty() {
                            t!(lang, "prefs.mitm.tester.empty_value")
                        } else {
                            op.value.as_str()
                        };
                        format!("{prefix} · {tag} {}: {val_preview}", op.name)
                    };
                    op_badges.push(
                        div()
                            .flex_shrink_0()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(5.))
                            .bg(color.opacity(0.12))
                            .font_family("Menlo")
                            .text_size(px(10.5))
                            .text_color(color)
                            .child(desc)
                            .into_any_element(),
                    );
                }
            }
            for (prefix, ops) in [
                ("Req JSON", &sim.policy.request_json_ops),
                ("Resp JSON", &sim.policy.response_json_ops),
            ] {
                for op in ops {
                    let (tag, color) = match op.op {
                        JsonRewriteOp::Edit => ("EDIT", amber),
                        JsonRewriteOp::Add => ("ADD", green),
                        JsonRewriteOp::Delete => ("DEL", red),
                    };
                    let desc = if op.op == JsonRewriteOp::Delete {
                        format!("{prefix} · {tag} {}", op.path)
                    } else {
                        format!("{prefix} · {tag} {} = {}", op.path, op.value)
                    };
                    op_badges.push(
                        div()
                            .flex_shrink_0()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(5.))
                            .bg(color.opacity(0.12))
                            .font_family("Menlo")
                            .text_size(px(10.5))
                            .text_color(color)
                            .child(desc)
                            .into_any_element(),
                    );
                }
            }
        }

        div()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(soft_border(is_dark))
            .bg(section_card_bg(is_dark))
            .flex()
            .flex_col()
            .gap_1p5()
            .text_xs()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.muted_foreground)
                            .child(t!(lang, "prefs.mitm.tester.prefix")),
                    )
                    .child(
                        div()
                            .id("mitm-test-app-tip")
                            .w(px(120.))
                            .flex_shrink_0()
                            .input_value_tooltip(&self.mitm.test_app_input, false)
                            .child(Input::new(&self.mitm.test_app_input).small()),
                    )
                    .child(
                        div()
                            .id("mitm-test-host-tip")
                            .w(px(240.))
                            .flex_shrink_0()
                            .font_family("Menlo")
                            .input_value_tooltip(&self.mitm.test_host_input, true)
                            .child(Input::new(&self.mitm.test_host_input).small()),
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
                                    .id("mitm-test-hit-tip")
                                    .flex_1()
                                    .min_w(px(0.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.foreground)
                                    .truncate()
                                    .full_text_tooltip(hit_label.clone(), false)
                                    .child(hit_label),
                            )
                            .child(status_badge)
                            .when(sim.policy.stopped_early && !is_blocked, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .px_2()
                                        .py_0p5()
                                        .rounded_full()
                                        .bg(amber.opacity(0.16))
                                        .font_family("Menlo")
                                        .text_size(px(10.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(amber)
                                        .child(t!(lang, "prefs.mitm.rules.return_badge")),
                                )
                            })
                            .when_some(sim.cert_cn.as_deref(), |el, cn| {
                                let cert_text = tf!(lang, "prefs.mitm.tester.cert_issued", cn = cn);
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_size(px(10.5))
                                        .px_2()
                                        .py_0p5()
                                        .rounded_full()
                                        .bg(soft_pill_bg(is_dark))
                                        .text_color(theme.muted_foreground)
                                        .child(cert_text),
                                )
                            }),
                    ),
            )
            .when_some(
                (effective_active || sim.policy.stopped_early)
                    .then_some(sim.policy.matched_url_rule_pattern.as_deref())
                    .flatten(),
                |el, url_pat| {
                    let matched_url_text =
                        tf!(lang, "prefs.mitm.tester.matched_url", url = url_pat);
                    el.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .id("mitm-test-matched-url-tip")
                                    .font_family("Menlo")
                                    .text_size(px(10.5))
                                    .text_color(theme.muted_foreground)
                                    .full_text_tooltip(url_pat.to_string(), true)
                                    .child(matched_url_text),
                            )
                            .children(op_badges),
                    )
                },
            )
    }

    pub(super) fn load_mitm_from_config(
        &mut self,
        mitm: MitmConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mitm.enabled = mitm.enabled;
        self.mitm.rules = mitm
            .rules
            .into_iter()
            .map(MitmRuleDraft::from_model)
            .collect();
        self.mitm.selected_rule_id = self.mitm.rules.first().map(|r| r.id.clone());
        self.load_selected_mitm_rule_into_inputs(window, cx);
    }
}

fn parse_test_scheme_host_path(raw: &str) -> (bool, String, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (false, "www.google.com".to_string(), "/".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_plain_http, after_scheme) = if lower.starts_with("http://") {
        (true, &trimmed[7..])
    } else if lower.starts_with("https://") {
        (false, &trimmed[8..])
    } else if lower.starts_with("ws://") {
        (true, &trimmed[5..])
    } else if lower.starts_with("wss://") {
        (false, &trimmed[6..])
    } else {
        (false, trimmed)
    };
    let (authority, rest) = match after_scheme.find(['/', '?', '#']) {
        Some(pos) => (&after_scheme[..pos], &after_scheme[pos..]),
        None => (after_scheme, ""),
    };
    let authority = authority.trim();
    let host = if let Some(r) = authority.strip_prefix('[') {
        r.split_once(']').map(|(ipv6, _)| ipv6).unwrap_or(authority)
    } else if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
        && p.parse::<u16>().is_ok()
    {
        h
    } else {
        authority
    };
    let effective_host = if host.is_empty() {
        "www.google.com".to_string()
    } else {
        host.to_string()
    };
    let without_frag = rest.split('#').next().unwrap_or("");
    let path_and_query = if without_frag.is_empty() {
        "/".to_string()
    } else if without_frag.starts_with('?') {
        format!("/{without_frag}")
    } else {
        without_frag.to_string()
    };
    (is_plain_http, effective_host, path_and_query)
}

pub(super) fn rewrite_value_placeholder(op: HeaderRewriteOp, lang: AppLanguage) -> &'static str {
    match op {
        HeaderRewriteOp::Set => t!(lang, "prefs.mitm.rewrite.placeholder_set"),
        HeaderRewriteOp::Replace => t!(lang, "prefs.mitm.rewrite.placeholder_replace"),
        HeaderRewriteOp::Append => t!(lang, "prefs.mitm.rewrite.placeholder_append"),
        HeaderRewriteOp::Remove => "",
    }
}

pub(super) fn json_value_placeholder(op: JsonRewriteOp, lang: AppLanguage) -> &'static str {
    match op {
        JsonRewriteOp::Edit => t!(lang, "prefs.mitm.json.placeholder_value_edit"),
        JsonRewriteOp::Add => t!(lang, "prefs.mitm.json.placeholder_value_add"),
        JsonRewriteOp::Delete => "",
    }
}

pub(super) fn format_inline_header_error(err: HeaderValidationError, lang: AppLanguage) -> String {
    match err {
        HeaderValidationError::EmptyName => t!(lang, "prefs.mitm.err.header_empty").to_string(),
        HeaderValidationError::ForbiddenName(name) => {
            tf!(lang, "prefs.mitm.err.header_forbidden", name = name)
        }
        HeaderValidationError::InvalidName(name) => {
            tf!(lang, "prefs.mitm.err.header_invalid_name", name = name)
        }
        HeaderValidationError::InvalidValue(_) => {
            t!(lang, "prefs.mitm.err.header_invalid_value").to_string()
        }
        HeaderValidationError::InvalidHostRewrite => {
            t!(lang, "prefs.mitm.err.header_invalid_host").to_string()
        }
    }
}

pub(super) fn format_inline_json_error(err: JsonPathError, lang: AppLanguage) -> String {
    match err {
        JsonPathError::EmptyPath => t!(lang, "prefs.mitm.err.json_path_empty").to_string(),
        other => tf!(
            lang,
            "prefs.mitm.err.json_path_invalid",
            detail = other.to_string()
        ),
    }
}

fn format_header_validation_error(
    rule_num: usize,
    rule_label: &str,
    err: HeaderValidationError,
    lang: AppLanguage,
) -> String {
    let detail = format_inline_header_error(err, lang);
    tf!(
        lang,
        "prefs.mitm.err.rule_rewrite_invalid",
        num = rule_num,
        label = rule_label,
        detail = detail
    )
}

#[cfg(test)]
mod tests {
    use proxytap_mitm::{UrlRuleAction, UrlScheme};

    use super::{UrlRewriteSubTab, UrlRuleDraft};

    fn sample_url(scheme: UrlScheme, host: &str, path: &str) -> UrlRuleDraft {
        UrlRuleDraft {
            id: "u1".to_string(),
            enabled: true,
            scheme,
            host: host.to_string(),
            path: path.to_string(),
            action: UrlRuleAction::Rewrite,
            stop_after_match: false,
            header_rewrites: Vec::new(),
            json_rewrites: Vec::new(),
            expanded: true,
            active_tab: UrlRewriteSubTab::ReqHeader,
        }
    }

    #[test]
    fn formatted_url_keeps_blank_draft_empty_instead_of_fake_wildcard() {
        assert_eq!(sample_url(UrlScheme::Any, "", "").formatted_url(), "*://");
        assert_eq!(
            sample_url(UrlScheme::Https, "", "").formatted_url(),
            "https://"
        );
        assert_eq!(
            sample_url(UrlScheme::Any, "*", "*").formatted_url(),
            "*://*/*"
        );
        assert_eq!(
            sample_url(UrlScheme::Https, "api.example.com", "").formatted_url(),
            "https://api.example.com/"
        );
        assert_eq!(
            sample_url(UrlScheme::Https, "api.example.com", "/v1/*").formatted_url(),
            "https://api.example.com/v1/*"
        );
    }
}
