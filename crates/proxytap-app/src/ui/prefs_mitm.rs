use std::collections::HashSet;
use std::net::IpAddr;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Disableable, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::{
    CaTrustStatus, HeaderRewriteAction, HeaderRewriteOp, HeaderRewritePlan, HeaderRewriteTarget,
    HeaderValidationError, MitmConfig, MitmFlowContext, MitmMatchOrigin, MitmMatchResult, MitmRule,
    MitmRuleAction, compute_wildcard_cert_plan, evaluate_header_rewrite, evaluate_mitm,
    validate_header_action,
};
use proxytap_transparent::{HostTokenKind, classify_host_token, validate_app_token};
use proxytap_tray::config::AppLanguage;
use uuid::Uuid;

use crate::platform::{show_hud_toast, write_clipboard};

use super::i18n::format_controller_error;
use super::prefs_transparent::{
    count_chip, field_label, hit_badge, soft_badge, summary_card, toolbar_icon_btn,
};
use super::prefs_view::PrefsView;
use super::tag_input::{
    TagKind, chips_from_model_tokens, commit_tag_tokens, host_token_error_detail,
    model_tokens_from_chips, render_tag_input_box, summarize_chips,
};
use super::theme::{
    danger_color, elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg,
    soft_border, soft_pill_bg, success_color, warning_color,
};
use super::window_shell::restore_window_focus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmSubTab {
    Rules,
    Ca,
}

pub(super) struct RewriteActionInputs {
    pub name: Entity<InputState>,
    pub value: Entity<InputState>,
    pub _subs: Vec<Subscription>,
}

#[derive(Debug, Clone)]
pub struct MitmRuleDraft {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub apps: Vec<String>,
    pub hosts: Vec<String>,
    pub action: MitmRuleAction,
    pub header_rewrites: Vec<HeaderRewriteAction>,
}

impl MitmRuleDraft {
    pub fn from_model(rule: MitmRule) -> Self {
        Self {
            id: rule.id,
            name: rule.name,
            enabled: rule.enabled,
            apps: chips_from_model_tokens(rule.apps),
            hosts: chips_from_model_tokens(rule.hosts),
            action: rule.action,
            header_rewrites: rule.header_rewrites,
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
        self.header_rewrites
            .iter()
            .filter(|a| a.is_active_and_valid())
            .count()
    }

    pub fn to_model(&self, lang: AppLanguage) -> MitmRule {
        MitmRule {
            id: self.id.clone(),
            name: self.display_name(lang),
            enabled: self.enabled,
            apps: model_tokens_from_chips(&self.apps),
            hosts: model_tokens_from_chips(&self.hosts),
            action: self.action,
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
        }
    }
}

struct MitmRuleSimulation {
    is_plain_http: bool,
    mitm: MitmMatchResult,
    cert_cn: Option<String>,
    rewrite: HeaderRewritePlan,
}

impl PrefsView {
    pub(super) fn is_mitm_ca_trusted(&self) -> bool {
        matches!(
            self.mitm_ca_info.as_ref().map(|i| i.trust_status),
            Some(CaTrustStatus::Trusted)
        )
    }

    pub(super) fn selected_mitm_rule_index(&self) -> Option<usize> {
        let id = self.mitm_selected_rule_id.as_deref()?;
        self.mitm_rules.iter().position(|r| r.id == id)
    }

    pub(super) fn selected_mitm_rule_mut(&mut self) -> Option<&mut MitmRuleDraft> {
        let idx = self.selected_mitm_rule_index()?;
        self.mitm_rules.get_mut(idx)
    }

    pub(super) fn flush_selected_mitm_rule_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pending_name = self.mitm_rule_name_input.read(cx).value().to_string();
        let pending_hosts = self.mitm_rule_hosts_input.read(cx).value().to_string();
        let pending_apps = self.mitm_rule_apps_input.read(cx).value().to_string();
        let rewrite_vals: Vec<(String, String, String)> = self
            .mitm_rewrite_inputs
            .iter()
            .map(|(aid, inp)| {
                (
                    aid.clone(),
                    inp.name.read(cx).value().to_string(),
                    inp.value.read(cx).value().to_string(),
                )
            })
            .collect();

        if let Some(idx) = self.selected_mitm_rule_index()
            && let Some(rule) = self.mitm_rules.get_mut(idx)
        {
            rule.name = pending_name;
            commit_tag_tokens(&mut rule.hosts, &pending_hosts);
            commit_tag_tokens(&mut rule.apps, &pending_apps);
            for (aid, hname, hval) in rewrite_vals {
                if let Some(act) = rule.header_rewrites.iter_mut().find(|a| a.id == aid) {
                    act.name = hname;
                    act.value = hval;
                }
            }
        }

        let prev = self.mitm_syncing_inputs;
        self.mitm_syncing_inputs = true;
        if !pending_hosts.is_empty() {
            self.mitm_rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        if !pending_apps.is_empty() {
            self.mitm_rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.mitm_syncing_inputs = prev;
    }

    fn sync_selected_mitm_rewrite_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.language;
        let actions: Vec<HeaderRewriteAction> = self
            .selected_mitm_rule_index()
            .and_then(|i| self.mitm_rules.get(i))
            .map(|r| r.header_rewrites.clone())
            .unwrap_or_default();

        let keep_ids: HashSet<&str> = actions.iter().map(|a| a.id.as_str()).collect();
        self.mitm_rewrite_inputs
            .retain(|id, _| keep_ids.contains(id.as_str()));

        let prev = self.mitm_syncing_inputs;
        self.mitm_syncing_inputs = true;
        for act in actions {
            if self.mitm_rewrite_inputs.contains_key(&act.id) {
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

            let aid_name = act.id.clone();
            let sub_name = cx.subscribe_in(
                &name_input,
                window,
                move |this, input, event: &InputEvent, _window, cx| {
                    if matches!(event, InputEvent::Change) && !this.mitm_syncing_inputs {
                        let val = input.read(cx).value().to_string();
                        if let Some(rule) = this.selected_mitm_rule_mut()
                            && let Some(a) =
                                rule.header_rewrites.iter_mut().find(|a| a.id == aid_name)
                        {
                            a.name = val;
                            cx.notify();
                        }
                    }
                },
            );

            let aid_val = act.id.clone();
            let sub_val = cx.subscribe_in(
                &value_input,
                window,
                move |this, input, event: &InputEvent, _window, cx| {
                    if matches!(event, InputEvent::Change) && !this.mitm_syncing_inputs {
                        let val = input.read(cx).value().to_string();
                        if let Some(rule) = this.selected_mitm_rule_mut()
                            && let Some(a) =
                                rule.header_rewrites.iter_mut().find(|a| a.id == aid_val)
                        {
                            a.value = val;
                            cx.notify();
                        }
                    }
                },
            );

            self.mitm_rewrite_inputs.insert(
                act.id,
                RewriteActionInputs {
                    name: name_input,
                    value: value_input,
                    _subs: vec![sub_name, sub_val],
                },
            );
        }
        self.mitm_syncing_inputs = prev;
    }

    fn add_mitm_rewrite_action(
        &mut self,
        target: HeaderRewriteTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut() {
            rule.header_rewrites.push(HeaderRewriteAction {
                id: format!("rw-{}", Uuid::new_v4()),
                enabled: true,
                target,
                op: HeaderRewriteOp::Set,
                name: String::new(),
                value: String::new(),
            });
            self.sync_selected_mitm_rewrite_inputs(window, cx);
            cx.notify();
        }
    }

    fn remove_mitm_rewrite_action(
        &mut self,
        action_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(rule) = self.selected_mitm_rule_mut() {
            rule.header_rewrites.retain(|a| a.id != action_id);
            self.sync_selected_mitm_rewrite_inputs(window, cx);
            cx.notify();
        }
    }

    pub(super) fn load_selected_mitm_rule_into_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.mitm_syncing_inputs;
        self.mitm_syncing_inputs = true;

        let current = self
            .selected_mitm_rule_index()
            .and_then(|i| self.mitm_rules.get(i))
            .cloned();
        if let Some(rule) = current {
            self.mitm_rule_name_input
                .update(cx, |s, cx| s.set_value(rule.name, window, cx));
            self.mitm_rule_hosts_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.mitm_rule_apps_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }

        self.mitm_syncing_inputs = prev;
        self.mitm_rewrite_inputs.clear();
        self.sync_selected_mitm_rewrite_inputs(window, cx);
    }

    fn select_mitm_rule(&mut self, rule_id: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm_selected_rule_id.as_deref() == Some(rule_id.as_str()) {
            return;
        }
        self.flush_selected_mitm_rule_inputs(window, cx);
        self.mitm_selected_rule_id = Some(rule_id);
        self.load_selected_mitm_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn add_mitm_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_selected_mitm_rule_inputs(window, cx);
        let lang = self.language;
        let num = self.mitm_rules.len() + 1;
        let id = format!("mitm-{}", Uuid::new_v4());
        let name = tf!(lang, "prefs.mitm.new_rule_name", num = num);
        // Insert before a trailing catch-all (`*` or empty hosts) rule if one exists so new rules take effect immediately.
        let insert_idx = self
            .mitm_rules
            .last()
            .filter(|last| {
                (last.hosts.is_empty() || (last.hosts.len() == 1 && last.hosts[0].trim() == "*"))
                    && last.apps.is_empty()
            })
            .map(|_| self.mitm_rules.len() - 1)
            .unwrap_or(self.mitm_rules.len());
        self.mitm_rules.insert(
            insert_idx,
            MitmRuleDraft {
                id: id.clone(),
                name,
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*.example.com".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: Vec::new(),
            },
        );
        self.mitm_selected_rule_id = Some(id);
        self.load_selected_mitm_rule_into_inputs(window, cx);
        cx.notify();
    }

    fn delete_selected_mitm_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_mitm_rule_index() else {
            return;
        };
        self.mitm_rules.remove(idx);
        self.mitm_selected_rule_id = if self.mitm_rules.is_empty() {
            None
        } else {
            let next_idx = idx.min(self.mitm_rules.len() - 1);
            Some(self.mitm_rules[next_idx].id.clone())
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
        if target < 0 || target as usize >= self.mitm_rules.len() {
            return;
        }
        self.flush_selected_mitm_rule_inputs(window, cx);
        self.mitm_rules.swap(idx, target as usize);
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
            enabled: self.mitm_enabled,
            rules: self.mitm_rules.iter().map(|r| r.to_model(lang)).collect(),
            rules_initialized: true,
            ..MitmConfig::default()
        }
    }

    pub(super) fn build_validated_mitm_payload(
        &self,
        lang: AppLanguage,
    ) -> Result<MitmConfig, String> {
        let mut rules = Vec::with_capacity(self.mitm_rules.len());
        for (idx, rule) in self.mitm_rules.iter().enumerate() {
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
            for host_tok in &rule.hosts {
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
            }
            for action in &rule.header_rewrites {
                if !action.enabled {
                    continue;
                }
                if let Err(err) = validate_header_action(action) {
                    return Err(format_header_validation_error(idx + 1, &label, err, lang));
                }
            }
            rules.push(rule.to_model(lang));
        }
        Ok(MitmConfig {
            enabled: self.mitm_enabled,
            rules,
            rules_initialized: true,
            ..MitmConfig::default()
        })
    }

    pub(super) fn refresh_mitm_ca_info_async(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ca = self.controller.mitm_ca();
        let ctrl = std::sync::Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let (res, revoked) = cx
                .background_executor()
                .spawn(async move {
                    let revoked = ctrl.verify_mitm_ca_or_disable();
                    let info = ca.ensure_ca();
                    (info, revoked)
                })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| {
                if let Ok(info) = res {
                    let trusted = info.trust_status == CaTrustStatus::Trusted;
                    this.mitm_ca_info = Some(info);
                    if !trusted && (revoked || this.mitm_enabled) {
                        this.mitm_enabled = false;
                        this.mitm_sub_tab = MitmSubTab::Ca;
                        let lang = this.language;
                        (this.on_saved)(
                            Some(t!(lang, "toast.mitm_ca_revoked_banner").to_string()),
                            true,
                            cx,
                        );
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn simulate_mitm_match(&self, cx: &App) -> MitmRuleSimulation {
        let lang = self.language;
        let cfg = self.build_preview_mitm_config(lang);

        let raw_app = self.mitm_test_app_input.read(cx).value().trim().to_string();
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
            .mitm_test_host_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let (is_plain_http, effective_host) = parse_test_scheme_and_host(&raw_input);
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
        let mitm = evaluate_mitm(&cfg, &flow, 0);
        let rewrite = evaluate_header_rewrite(&cfg, &flow, 0);
        let cert_cn = (!is_plain_http && mitm.decrypt)
            .then(|| compute_wildcard_cert_plan(&effective_host).common_name);

        MitmRuleSimulation {
            is_plain_http,
            mitm,
            cert_cn,
            rewrite,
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

        let is_rules = self.mitm_sub_tab == MitmSubTab::Rules;
        let ca_trusted = self.is_mitm_ca_trusted();
        let sim_result = self.mitm_show_tester.then(|| self.simulate_mitm_match(cx));

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_hidden()
            // Sub-header strip: Segmented Switch (Decryption Rules | Root CA) + Master Toggle + Tester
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
                                        this.mitm_sub_tab = MitmSubTab::Rules;
                                        cx.notify();
                                    }))
                                    .child(t!(lang, "prefs.mitm.subtab.rules"))
                                    .child(count_chip(self.mitm_rules.len(), is_dark, theme)),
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
                                        this.mitm_sub_tab = MitmSubTab::Ca;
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
                                div()
                                    .px_2p5()
                                    .py_1()
                                    .rounded(px(7.))
                                    .bg(if self.mitm_enabled {
                                        green.opacity(0.14)
                                    } else {
                                        soft_pill_bg(is_dark)
                                    })
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if self.mitm_enabled {
                                        green
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(
                                        if self.mitm_enabled {
                                            green
                                        } else {
                                            theme.muted_foreground.opacity(0.6)
                                        },
                                    ))
                                    .child(if self.mitm_enabled {
                                        t!(lang, "prefs.mitm.status.enabled_in_tray")
                                    } else {
                                        t!(lang, "prefs.mitm.status.off_in_tray")
                                    }),
                            )
                            .child(
                                div()
                                    .id("mitm-toggle-tester")
                                    .cursor_pointer()
                                    .px_2p5()
                                    .py_1()
                                    .rounded(px(7.))
                                    .bg(if self.mitm_show_tester {
                                        theme.primary.opacity(0.12)
                                    } else {
                                        soft_pill_bg(is_dark)
                                    })
                                    .hover(|s| s.bg(theme.primary.opacity(0.16)))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(if self.mitm_show_tester {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if self.mitm_show_tester {
                                        theme.primary
                                    } else {
                                        theme.foreground
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.mitm_show_tester = !this.mitm_show_tester;
                                        cx.notify();
                                    }))
                                    .child(Icon::new(LucideIcon::FlaskConical).size(px(12.5)))
                                    .child(t!(lang, "prefs.mitm.tester.title")),
                            ),
                    ),
            )
            // Collapsible Unified Rule Tester Bar (Decryption + Header Rewrite)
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
            sim.rewrite.matched_rule_index,
            sim.rewrite.matched_rule_name.as_deref(),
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

        let can_rewrite = if sim.is_plain_http {
            !sim.rewrite.is_empty()
        } else {
            sim.mitm.decrypt && ca_trusted && !sim.rewrite.is_empty()
        };

        let status_badge = if sim.is_plain_http {
            div()
                .flex_shrink_0()
                .px_2()
                .py_0p5()
                .rounded_full()
                .bg(theme.primary.opacity(0.14))
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.primary)
                .child(if can_rewrite {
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
                .child(if can_rewrite {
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
                .child(if !self.mitm_enabled {
                    t!(lang, "prefs.mitm.tester.mitm_off_bypass")
                } else if !ca_trusted {
                    t!(lang, "prefs.mitm.tester.ca_untrusted_bypass")
                } else {
                    t!(lang, "prefs.mitm.tester.https_bypass")
                })
                .into_any_element()
        };

        let mut op_badges: Vec<AnyElement> = Vec::new();
        if can_rewrite {
            for (prefix, ops) in [
                ("Req", &sim.rewrite.request_ops),
                ("Resp", &sim.rewrite.response_ops),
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
                            .w(px(128.))
                            .flex_shrink_0()
                            .child(Input::new(&self.mitm_test_app_input).small()),
                    )
                    .child(
                        div()
                            .w(px(210.))
                            .flex_shrink_0()
                            .font_family("Menlo")
                            .child(Input::new(&self.mitm_test_host_input).small()),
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
                            .child(status_badge)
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
            .when(!op_badges.is_empty(), |el| {
                el.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_1p5()
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(theme.muted_foreground)
                                .child(t!(lang, "prefs.mitm.tester.rewrites_prefix")),
                        )
                        .children(op_badges),
                )
            })
    }

    fn render_mitm_rules_view(
        &self,
        sim_result: Option<&MitmRuleSimulation>,
        ca_trusted: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let amber = warning_color(is_dark);

        let q = self
            .mitm_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let matched_custom_id = sim_result.and_then(|s| {
            s.rewrite
                .matched_rule_id
                .as_deref()
                .or(match &s.mitm.origin {
                    MitmMatchOrigin::CustomRule { id, .. } => Some(id.as_str()),
                    _ => None,
                })
        });

        let has_any_enabled_rewrites = self
            .mitm_rules
            .iter()
            .any(|r| r.enabled && r.active_rewrite_count() > 0);

        let sel_idx = self.selected_mitm_rule_index();
        let can_del = sel_idx.is_some();
        let can_up = sel_idx.is_some_and(|i| i > 0);
        let can_down = sel_idx.is_some_and(|i| i + 1 < self.mitm_rules.len());
        let footer_count = tf!(
            lang,
            "prefs.mitm.rules.count",
            count = self.mitm_rules.len()
        );

        let mut list_items: Vec<AnyElement> = Vec::new();

        for (idx, rule) in self.mitm_rules.iter().enumerate() {
            if !q.is_empty() {
                let rw_hay: String = rule
                    .header_rewrites
                    .iter()
                    .map(|a| format!("{} {}", a.name, a.value))
                    .collect::<Vec<_>>()
                    .join(" ");
                let hay = format!(
                    "{} {} {} {}",
                    rule.name,
                    rule.apps.join(" "),
                    rule.hosts.join(" "),
                    rw_hay,
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            let rule_id = rule.id.clone();
            let toggle_id = rule.id.clone();
            let selected = self.mitm_selected_rule_id.as_deref() == Some(rule.id.as_str());
            let hit = matched_custom_id == Some(rule.id.as_str());
            let is_decrypt = rule.action == MitmRuleAction::Decrypt;
            let rw_count = rule.active_rewrite_count();
            let (badge_text, badge_color) = if is_decrypt {
                (t!(lang, "prefs.mitm.action.decrypt").to_string(), amber)
            } else {
                (
                    t!(lang, "prefs.mitm.action.bypass").to_string(),
                    theme.muted_foreground,
                )
            };
            let host_summary = summarize_chips(&rule.hosts);
            let app_summary = summarize_chips(&rule.apps);
            let summary_line = tf!(
                lang,
                "prefs.mitm.rules.summary_line",
                hosts = host_summary,
                apps = app_summary
            );

            list_items.push(
                div()
                    .id(("mitm-rule-row", idx))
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
                        this.select_mitm_rule(rule_id.clone(), window, cx);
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
                                                Checkbox::new(("mitm-rule-cb", idx))
                                                    .small()
                                                    .checked(rule.enabled)
                                                    .on_click(cx.listener(
                                                        move |this, checked: &bool, _window, cx| {
                                                            if let Some(r) = this
                                                                .mitm_rules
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
                                        el.child(hit_badge(t!(lang, "common.hit"), amber))
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .when(rw_count > 0, |el| {
                                        let rw_label = tf!(
                                            lang,
                                            "prefs.mitm.rules.rw_badge",
                                            count = rw_count
                                        );
                                        el.child(soft_badge(rw_label, theme.primary))
                                    })
                                    .child(soft_badge(badge_text, badge_color)),
                            ),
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

        if self.mitm_rules.is_empty() {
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
                    .child(t!(lang, "prefs.mitm.rules.empty_hint"))
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_hidden()
            // Inline Untrusted CA Reminder Bar (only when MITM is checked and Root CA isn't trusted yet)
            .when(self.mitm_enabled && !ca_trusted, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(amber.opacity(0.35))
                        .bg(amber.opacity(0.10))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Icon::new(LucideIcon::TriangleAlert)
                                        .size(px(14.))
                                        .text_color(amber),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .truncate()
                                        .child(t!(lang, "prefs.mitm.banner.ca_untrusted")),
                                ),
                        )
                        .child(
                            div()
                                .id("mitm-jump-to-ca")
                                .flex_shrink_0()
                                .cursor_pointer()
                                .px_2p5()
                                .py_1()
                                .rounded(px(6.))
                                .bg(amber.opacity(0.18))
                                .hover(|s| s.bg(amber.opacity(0.28)))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(amber)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.flush_selected_mitm_rule_inputs(window, cx);
                                    this.mitm_sub_tab = MitmSubTab::Ca;
                                    this.refresh_mitm_ca_info_async(window, cx);
                                    cx.notify();
                                }))
                                .child(t!(lang, "prefs.mitm.banner.trust_ca_link")),
                        ),
                )
            })
            // Subtle HTTP-only info bar when MITM is OFF but Header Rewrites are configured
            .when(!self.mitm_enabled && has_any_enabled_rewrites, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(amber.opacity(0.30))
                        .bg(amber.opacity(0.08))
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(Icon::new(LucideIcon::Info).size(px(13.5)).text_color(amber))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .text_xs()
                                .text_color(theme.foreground)
                                .truncate()
                                .child(t!(lang, "prefs.mitm.banner.mitm_off")),
                        ),
                )
            })
            // Split Master-Detail
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .overflow_hidden()
                    // Left Rule List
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
                                            .child(Input::new(&self.mitm_search_input).small()),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "common.first_match")),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_h(px(0.))
                                    .overflow_y_scrollbar()
                                    .id("prefs-mitm-rules-list-scroll")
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
                                                    "mitm-rule-add",
                                                    LucideIcon::Plus,
                                                    true,
                                                    is_dark,
                                                    theme,
                                                )
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.add_mitm_rule(window, cx);
                                                })),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-del",
                                                    LucideIcon::Minus,
                                                    can_del,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_del, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.delete_selected_mitm_rule(
                                                                window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .w(px(1.))
                                                    .h(px(14.))
                                                    .mx_1()
                                                    .bg(soft_border(is_dark)),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-up",
                                                    LucideIcon::ChevronUp,
                                                    can_up,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_up, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.move_selected_mitm_rule(
                                                                -1, window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-down",
                                                    LucideIcon::ChevronDown,
                                                    can_down,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_down, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.move_selected_mitm_rule(
                                                                1, window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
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
                    // Right Rule Detail
                    .child(self.render_mitm_rule_detail(lang, theme, window, cx)),
            )
            .into_any_element()
    }

    fn render_mitm_rule_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let Some((rule_idx, rule)) = self.mitm_selected_rule_id.as_deref().and_then(|sel_id| {
            self.mitm_rules
                .iter()
                .enumerate()
                .find(|(_, r)| r.id == sel_id)
        }) else {
            return div()
                .flex_1()
                .min_w(px(0.))
                .bg(theme.background)
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_2()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(t!(lang, "prefs.mitm.rules.select_prompt"));
        };

        let rule_enabled = rule.enabled;
        let is_decrypt = rule.action == MitmRuleAction::Decrypt;
        let rule_name_title = rule.display_name(lang);
        let host_chips = rule.hosts.clone();
        let app_chips = rule.apps.clone();
        let header_rewrites = rule.header_rewrites.clone();
        let ca_trusted = self.is_mitm_ca_trusted();
        let pick_prompt = t!(lang, "common.choose_application");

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
                                    .child(t!(lang, "prefs.mitm.rules.order_hint")),
                            ),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Checkbox::new("mitm-edit-rule-enabled")
                                .small()
                                .checked(rule_enabled)
                                .label(t!(lang, "common.enabled"))
                                .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                    if let Some(r) = this.selected_mitm_rule_mut() {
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
                    .id("prefs-mitm-rule-detail-scroll")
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
                                    .child(field_label(t!(lang, "common.rule_name"), theme))
                                    .child(Input::new(&self.mitm_rule_name_input).small()),
                            )
                            // Action Toggle (Decrypt vs Bypass)
                            .child(
                                div()
                                    .p_3p5()
                                    .rounded(px(10.))
                                    .border_1()
                                    .border_color(soft_border(is_dark))
                                    .bg(section_card_bg(is_dark))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_0p5()
                                            .child(field_label(
                                                t!(lang, "prefs.mitm.rules.action_heading"),
                                                theme,
                                            ))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(theme.muted_foreground)
                                                    .child(t!(lang, "prefs.mitm.rules.plain_http_note")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap_0p5()
                                            .p_0p5()
                                            .rounded(px(8.))
                                            .bg(segmented_track_bg(is_dark))
                                            .child(
                                                div()
                                                    .id("mitm-act-decrypt")
                                                    .cursor_pointer()
                                                    .px_3()
                                                    .py_1()
                                                    .rounded(px(6.))
                                                    .bg(if is_decrypt {
                                                        segmented_active_bg(is_dark)
                                                    } else {
                                                        gpui_kit::transparent_black()
                                                    })
                                                    .when(is_decrypt, |el| el.shadow_xs())
                                                    .flex()
                                                    .items_center()
                                                    .gap_1()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(if is_decrypt {
                                                        amber
                                                    } else {
                                                        theme.muted_foreground
                                                    })
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            if let Some(r) =
                                                                this.selected_mitm_rule_mut()
                                                            {
                                                                r.action =
                                                                    MitmRuleAction::Decrypt;
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::LockOpen)
                                                            .size(px(11.5)),
                                                    )
                                                    .child(t!(lang, "prefs.mitm.tester.https_decrypt")),
                                            )
                                            .child(
                                                div()
                                                    .id("mitm-act-bypass")
                                                    .cursor_pointer()
                                                    .px_3()
                                                    .py_1()
                                                    .rounded(px(6.))
                                                    .bg(if !is_decrypt {
                                                        segmented_active_bg(is_dark)
                                                    } else {
                                                        gpui_kit::transparent_black()
                                                    })
                                                    .when(!is_decrypt, |el| el.shadow_xs())
                                                    .flex()
                                                    .items_center()
                                                    .gap_1()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(if !is_decrypt {
                                                        green
                                                    } else {
                                                        theme.muted_foreground
                                                    })
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            if let Some(r) =
                                                                this.selected_mitm_rule_mut()
                                                            {
                                                                r.action =
                                                                    MitmRuleAction::Bypass;
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::Lock)
                                                            .size(px(11.5)),
                                                    )
                                                    .child(t!(lang, "prefs.mitm.action.bypass_long")),
                                            ),
                                    ),
                            )
                            // Target Hosts Tag Input
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(field_label(
                                        t!(lang, "common.target_hosts"),
                                        theme,
                                    ))
                                    .child(render_tag_input_box(
                                        "mitm-hosts-tagbox",
                                        TagKind::Host,
                                        &host_chips,
                                        &self.mitm_rule_hosts_input,
                                        lang,
                                        theme,
                                        window,
                                        cx,
                                        |this, idx, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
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
                                            .child(t!(lang, "prefs.mitm.rules.hosts_hint")),
                                    ),
                            )
                            // Optional Applications Tag Input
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
                                                t!(lang, "prefs.mitm.rules.apps_optional"),
                                                theme,
                                            ))
                                            .child(
                                                div()
                                                    .id("mitm-pick-app")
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
                                                                                    this.append_picked_mitm_apps(picked, cx);
                                                                                }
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
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::FolderOpen)
                                                            .size(px(11.5)),
                                                    )
                                                    .child(t!(lang, "common.choose_app")),
                                            ),
                                    )
                                    .child(render_tag_input_box(
                                        "mitm-apps-tagbox",
                                        TagKind::App,
                                        &app_chips,
                                        &self.mitm_rule_apps_input,
                                        lang,
                                        theme,
                                        window,
                                        cx,
                                        |this, idx, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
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
                                            .child(t!(lang, "prefs.mitm.rules.apps_hint")),
                                    ),
                            )
                            // Embedded Header Rewrite Section (Request & Response Headers)
                            .child(self.render_mitm_header_rewrite_section(
                                &header_rewrites,
                                is_decrypt,
                                ca_trusted,
                                lang,
                                theme,
                                cx,
                            )),
                    ),
            )
    }

    fn render_mitm_header_rewrite_section(
        &self,
        actions: &[HeaderRewriteAction],
        is_decrypt: bool,
        ca_trusted: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let (scope_text, scope_color) = if !is_decrypt {
            (
                t!(lang, "prefs.mitm.rewrite.scope_plain_only_bypass"),
                theme.muted_foreground,
            )
        } else if !self.mitm_enabled {
            (t!(lang, "prefs.mitm.rewrite.scope_mitm_off"), amber)
        } else if !ca_trusted {
            (t!(lang, "prefs.mitm.rewrite.scope_ca_untrusted"), amber)
        } else {
            (t!(lang, "prefs.mitm.rewrite.scope_http_and_https"), green)
        };

        let req_actions: Vec<&HeaderRewriteAction> = actions
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Request)
            .collect();
        let resp_actions: Vec<&HeaderRewriteAction> = actions
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Response)
            .collect();

        div()
            .pt_1()
            .flex()
            .flex_col()
            .gap_2p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(field_label(
                                t!(lang, "prefs.mitm.rewrite.section_title"),
                                theme,
                            ))
                            .child(count_chip(actions.len(), is_dark, theme)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(scope_color.opacity(0.12))
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(scope_color)
                            .child(scope_text),
                    ),
            )
            .child(self.render_header_rewrite_card(
                HeaderRewriteTarget::Request,
                t!(lang, "prefs.mitm.rewrite.request_headers"),
                &req_actions,
                theme.primary,
                lang,
                theme,
                cx,
            ))
            .child(self.render_header_rewrite_card(
                HeaderRewriteTarget::Response,
                t!(lang, "prefs.mitm.rewrite.response_headers"),
                &resp_actions,
                theme.primary,
                lang,
                theme,
                cx,
            ))
    }

    #[allow(clippy::too_many_arguments)]
    fn render_header_rewrite_card(
        &self,
        target: HeaderRewriteTarget,
        title: &'static str,
        actions: &[&HeaderRewriteAction],
        accent: Hsla,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let red = danger_color(is_dark);
        let target_tag = match target {
            HeaderRewriteTarget::Request => "req",
            HeaderRewriteTarget::Response => "resp",
        };

        let mut rows: Vec<AnyElement> = Vec::new();
        if actions.is_empty() {
            rows.push(
                div()
                    .px_3p5()
                    .py_2p5()
                    .border_t_1()
                    .border_color(soft_border(is_dark))
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(match target {
                        HeaderRewriteTarget::Request => {
                            t!(lang, "prefs.mitm.rewrite.empty_request")
                        }
                        HeaderRewriteTarget::Response => {
                            t!(lang, "prefs.mitm.rewrite.empty_response")
                        }
                    })
                    .into_any_element(),
            );
        } else {
            for (row_idx, act) in actions.iter().enumerate() {
                let Some(inputs) = self.mitm_rewrite_inputs.get(&act.id) else {
                    continue;
                };
                let aid_cb = act.id.clone();
                let aid_set = act.id.clone();
                let aid_replace = act.id.clone();
                let aid_append = act.id.clone();
                let aid_rm = act.id.clone();
                let aid_del = act.id.clone();

                let is_set = act.op == HeaderRewriteOp::Set;
                let is_replace = act.op == HeaderRewriteOp::Replace;
                let is_append = act.op == HeaderRewriteOp::Append;
                let is_del = act.op == HeaderRewriteOp::Remove;

                let inline_err = if !act.name.trim().is_empty() || !act.value.is_empty() {
                    validate_header_action(act)
                        .err()
                        .filter(|e| !matches!(e, HeaderValidationError::EmptyName))
                        .map(|e| format_inline_header_error(e, lang))
                } else {
                    None
                };

                rows.push(
                    div()
                        .px_3()
                        .py_2()
                        .border_t_1()
                        .border_color(soft_border(is_dark))
                        .when(!act.enabled, |el| el.opacity(0.5))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Checkbox::new((
                                        SharedString::from(format!("mitm-rw-cb-{target_tag}")),
                                        row_idx,
                                    ))
                                    .small()
                                    .checked(act.enabled)
                                    .on_click(cx.listener(
                                        move |this, checked: &bool, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
                                                && let Some(a) = r
                                                    .header_rewrites
                                                    .iter_mut()
                                                    .find(|a| a.id == aid_cb)
                                            {
                                                a.enabled = *checked;
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                                // 4-Way Operation Switcher: Set | Edit (if exists) | Append | Remove
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap_0p5()
                                        .p_0p5()
                                        .rounded(px(6.))
                                        .bg(segmented_track_bg(is_dark))
                                        .text_size(px(11.))
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-set-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_set {
                                                    theme.primary.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_set {
                                                    theme.primary
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_set {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_set,
                                                            HeaderRewriteOp::Set,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_set")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-rep-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_replace {
                                                    amber.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_replace {
                                                    amber
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_replace {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_replace,
                                                            HeaderRewriteOp::Replace,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_replace")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-app-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_append {
                                                    green.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_append {
                                                    green
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_append {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_append,
                                                            HeaderRewriteOp::Append,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_append")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-rm-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_del {
                                                    red.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_del {
                                                    red
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_del {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_rm,
                                                            HeaderRewriteOp::Remove,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "common.delete")),
                                        ),
                                )
                                // Header Name Input
                                .child(
                                    div()
                                        .w(px(154.))
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .child(Input::new(&inputs.name).small()),
                                )
                                // Header Value Input (or Remove Explanation Box)
                                .child(if is_del {
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .h(px(26.))
                                        .px_2p5()
                                        .rounded(px(6.))
                                        .border_1()
                                        .border_color(soft_border(is_dark))
                                        .bg(section_card_bg(is_dark))
                                        .flex()
                                        .items_center()
                                        .text_size(px(11.))
                                        .text_color(theme.muted_foreground)
                                        .truncate()
                                        .child(t!(lang, "prefs.mitm.rewrite.remove_hint"))
                                        .into_any_element()
                                } else {
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .font_family("Menlo")
                                        .child(Input::new(&inputs.value).small())
                                        .into_any_element()
                                })
                                // Delete Row Button
                                .child(
                                    div()
                                        .id((
                                            SharedString::from(format!("mitm-rw-del-{target_tag}")),
                                            row_idx,
                                        ))
                                        .cursor_pointer()
                                        .w(px(24.))
                                        .h(px(24.))
                                        .flex_shrink_0()
                                        .rounded(px(6.))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_color(theme.muted_foreground)
                                        .hover(move |s| s.bg(red.opacity(0.12)).text_color(red))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.remove_mitm_rewrite_action(
                                                aid_del.clone(),
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(Icon::new(LucideIcon::X).size(px(12.))),
                                ),
                        )
                        .when_some(inline_err, |el, msg| {
                            el.child(div().pl_6().text_size(px(11.)).text_color(red).child(msg))
                        })
                        .into_any_element(),
                );
            }
        }

        div()
            .rounded(px(10.))
            .border_1()
            .border_color(soft_border(is_dark))
            .bg(elevated_card_bg(is_dark))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .px_3p5()
                    .py_2()
                    .bg(section_card_bg(is_dark))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.foreground)
                                    .child(title),
                            )
                            .child(count_chip(actions.len(), is_dark, theme)),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("mitm-rw-add-{target_tag}")))
                            .cursor_pointer()
                            .px_2p5()
                            .py_0p5()
                            .rounded(px(6.))
                            .bg(accent.opacity(0.13))
                            .hover(move |s| s.bg(accent.opacity(0.22)))
                            .flex()
                            .items_center()
                            .gap_1()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(accent)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.add_mitm_rewrite_action(target, window, cx);
                            }))
                            .child(Icon::new(LucideIcon::Plus).size(px(11.)))
                            .child(t!(lang, "common.add")),
                    ),
            )
            .children(rows)
    }

    fn set_mitm_rewrite_op(
        &mut self,
        action_id: &str,
        op: HeaderRewriteOp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.language;
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(act) = rule.header_rewrites.iter_mut().find(|a| a.id == action_id)
        {
            act.op = op;
            if let Some(inp) = self.mitm_rewrite_inputs.get(action_id) {
                let ph = rewrite_value_placeholder(op, lang);
                inp.value
                    .update(cx, |s, cx| s.set_placeholder(ph, window, cx));
            }
            cx.notify();
        }
    }

    /// Renders the 10-year Root CA management card.
    fn render_mitm_ca_view(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let ca_trusted = self.is_mitm_ca_trusted();

        let (trust_color, trust_label) = match self.mitm_ca_info.as_ref().map(|i| i.trust_status) {
            Some(CaTrustStatus::Trusted) => (green, t!(lang, "prefs.mitm.ca.status_trusted")),
            Some(CaTrustStatus::NotTrusted) => (amber, t!(lang, "prefs.mitm.ca.status_untrusted")),
            Some(CaTrustStatus::Missing) => (
                theme.muted_foreground,
                t!(lang, "prefs.mitm.ca.status_not_generated"),
            ),
            None => (
                theme.muted_foreground,
                t!(lang, "prefs.mitm.ca.status_checking"),
            ),
        };

        let validity_value = self
            .mitm_ca_info
            .as_ref()
            .map(|i| {
                format!(
                    "{} ～ {}",
                    i.metadata.not_before_date, i.metadata.not_after_date
                )
            })
            .unwrap_or_else(|| t!(lang, "prefs.mitm.ca.validity_10y").to_string());
        let fingerprint = self
            .mitm_ca_info
            .as_ref()
            .map(|i| i.metadata.sha256_fingerprint.clone())
            .unwrap_or_else(|| "—".to_string());
        let cert_path_display = self
            .mitm_ca_info
            .as_ref()
            .map(|i| i.cert_path.display().to_string())
            .unwrap_or_else(|| self.controller.mitm_ca().cert_path().display().to_string());
        let fp_for_copy = fingerprint.clone();
        let export_prompt = t!(lang, "prefs.mitm.ca.choose_export_folder");

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_y_scrollbar()
            .id("prefs-mitm-ca-scroll")
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_4()
                    .px_6()
                    .py_6()
                    .when(self.mitm_enabled && !ca_trusted, |el| {
                        el.child(
                            div()
                                .w_full()
                                .max_w(px(760.))
                                .px_4()
                                .py_3()
                                .rounded(px(10.))
                                .border_1()
                                .border_color(amber.opacity(0.4))
                                .bg(amber.opacity(0.10))
                                .flex()
                                .items_center()
                                .gap_2p5()
                                .child(
                                    Icon::new(LucideIcon::TriangleAlert)
                                        .size(px(15.))
                                        .text_color(amber),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(t!(lang, "prefs.mitm.ca.untrusted_warning")),
                                ),
                        )
                    })
                    .child(
                        div()
                            .w_full()
                            .max_w(px(760.))
                            .p_5()
                            .rounded(px(12.))
                            .border_1()
                            .border_color(soft_border(is_dark))
                            .bg(section_card_bg(is_dark))
                            .flex()
                            .flex_col()
                            .gap_4()
                            // Card Header
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_start()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .flex()
                                            .items_start()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .w(px(36.))
                                                    .h(px(36.))
                                                    .rounded(px(9.))
                                                    .bg(theme.primary.opacity(0.12))
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .flex_shrink_0()
                                                    .child(
                                                        Icon::new(LucideIcon::ShieldCheck)
                                                            .size(px(18.))
                                                            .text_color(theme.primary),
                                                    ),
                                            )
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
                                                            .child("ProxyTap Local Root CA"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .child(t!(lang, "prefs.mitm.ca.desc")),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .px_2p5()
                                            .py_1()
                                            .rounded_full()
                                            .bg(trust_color.opacity(0.14))
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(trust_color)
                                            .child(
                                                div()
                                                    .w(px(6.5))
                                                    .h(px(6.5))
                                                    .rounded_full()
                                                    .bg(trust_color),
                                            )
                                            .child(trust_label),
                                    ),
                            )
                            // 3 Compact Metadata Cards
                            .child(
                                div()
                                    .flex()
                                    .gap_3()
                                    .child(summary_card(
                                        t!(lang, "prefs.mitm.ca.field_validity"),
                                        validity_value,
                                        is_dark,
                                        theme,
                                    ))
                                    .child(summary_card(
                                        t!(lang, "prefs.mitm.ca.field_algorithm"),
                                        "ECDSA P-256 · SHA-256",
                                        is_dark,
                                        theme,
                                    ))
                                    .child(summary_card(
                                        t!(lang, "prefs.mitm.ca.field_cert_file"),
                                        "mitm-ca.crt",
                                        is_dark,
                                        theme,
                                    )),
                            )
                            // SHA-256 Fingerprint Box
                            .child(
                                div()
                                    .p_3()
                                    .rounded(px(9.))
                                    .border_1()
                                    .border_color(soft_border(is_dark))
                                    .bg(elevated_card_bg(is_dark))
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(theme.muted_foreground)
                                                    .child(t!(lang, "prefs.mitm.ca.field_fingerprint")),
                                            )
                                            .child(
                                                div()
                                                    .id("mitm-copy-fp")
                                                    .cursor_pointer()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded(px(5.))
                                                    .bg(soft_pill_bg(is_dark))
                                                    .hover(|s| {
                                                        s.bg(theme.primary.opacity(0.14))
                                                            .text_color(theme.primary)
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .gap_1()
                                                    .text_size(px(11.))
                                                    .text_color(theme.muted_foreground)
                                                    .on_click(cx.listener(
                                                        move |this, _, _window, cx| {
                                                            write_clipboard(&fp_for_copy);
                                                            show_hud_toast(
                                                                t!(this.language, "prefs.mitm.ca.toast_fingerprint_copied"),
                                                                cx,
                                                            );
                                                        },
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::Copy).size(px(11.)),
                                                    )
                                                    .child(t!(lang, "common.copy")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.foreground)
                                            .child(fingerprint),
                                    ),
                            )
                            // Action Buttons Row
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Button::new("mitm-ca-install")
                                            .small()
                                            .primary()
                                            .disabled(self.mitm_ca_busy)
                                            .label(if self.mitm_ca_busy {
                                                t!(lang, "common.working")
                                            } else {
                                                t!(lang, "prefs.mitm.ca.action_install_trust")
                                            })
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.install_mitm_ca(window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-open-keychain")
                                            .small()
                                            .disabled(self.mitm_ca_busy)
                                            .label(t!(lang, "prefs.mitm.ca.action_open_keychain"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.open_mitm_ca_in_keychain(window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-export")
                                            .small()
                                            .disabled(self.mitm_ca_busy)
                                            .label(t!(lang, "prefs.mitm.ca.action_export"))
                                            .on_click(cx.listener(move |_this, _, window, cx| {
                                                let receiver =
                                                    cx.prompt_for_paths(PathPromptOptions {
                                                        files: false,
                                                        directories: true,
                                                        multiple: false,
                                                        prompt: Some(export_prompt.into()),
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
                                                                this.export_mitm_ca(
                                                                    dir, window, cx,
                                                                );
                                                            }
                                                            restore_window_focus(window, cx);
                                                        },
                                                    );
                                                })
                                                .detach();
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-copy-env")
                                            .small()
                                            .label(t!(lang, "prefs.mitm.ca.action_copy_env"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                let cmd = this
                                                    .controller
                                                    .mitm_ca()
                                                    .terminal_trust_env_command();
                                                write_clipboard(&cmd);
                                                show_hud_toast(
                                                    t!(this.language, "prefs.mitm.ca.toast_env_copied"),
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-regen")
                                            .small()
                                            .disabled(self.mitm_ca_busy)
                                            .label(t!(lang, "prefs.mitm.ca.action_regenerate"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.regenerate_mitm_ca(window, cx);
                                            })),
                                    ),
                            )
                            // Node / Electron auto-sync note + Local Path Footer Note
                            .child(
                                div()
                                    .pt_1()
                                    .border_t_1()
                                    .border_color(soft_border(is_dark))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "prefs.mitm.ca.node_env_note")),
                                    )
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .child(cert_path_display),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn install_mitm_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm_ca_busy {
            return;
        }
        self.mitm_ca_busy = true;
        cx.notify();

        let ca = self.controller.mitm_ca();
        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let info = ca.install_and_trust_ca()?;
                    let trusted = info.trust_status == CaTrustStatus::Trusted;
                    ctrl.sync_mitm_ca_trust(trusted);
                    Ok(info)
                })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.mitm_ca_busy = false;
                match res {
                    Ok(info) => {
                        let trusted = info.trust_status == CaTrustStatus::Trusted;
                        this.mitm_ca_info = Some(info);
                        (this.on_saved)(None, false, cx);
                        show_hud_toast(
                            if trusted {
                                t!(lang, "prefs.mitm.ca.toast_installed_trusted")
                            } else {
                                t!(lang, "prefs.mitm.ca.toast_imported_keychain")
                            },
                            cx,
                        );
                    }
                    Err(err) => {
                        let ctrl_err = proxytap_tray::ControllerError::MitmCa(err);
                        (this.on_saved)(Some(format_controller_error(lang, &ctrl_err)), true, cx);
                    }
                }
                restore_window_focus(window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn open_mitm_ca_in_keychain(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ca = self.controller.mitm_ca();
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ca.open_in_keychain_access() })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| {
                match res {
                    Ok(info) => {
                        this.mitm_ca_info = Some(info);
                        show_hud_toast(t!(lang, "prefs.mitm.ca.toast_opened_keychain"), cx);
                    }
                    Err(err) => {
                        let ctrl_err = proxytap_tray::ControllerError::MitmCa(err);
                        (this.on_saved)(Some(format_controller_error(lang, &ctrl_err)), true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn export_mitm_ca(
        &mut self,
        dir: std::path::PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ca = self.controller.mitm_ca();
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ca.export_ca_cert(&dir) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(saved) => {
                        let msg = tf!(lang, "prefs.mitm.ca.toast_exported", path = saved.display());
                        show_hud_toast(&msg, cx);
                    }
                    Err(err) => {
                        let ctrl_err = proxytap_tray::ControllerError::MitmCa(err);
                        (this.on_saved)(Some(format_controller_error(lang, &ctrl_err)), true, cx);
                    }
                }
                restore_window_focus(window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn regenerate_mitm_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm_ca_busy {
            return;
        }
        self.mitm_ca_busy = true;
        cx.notify();

        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.regenerate_mitm_ca() })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.mitm_ca_busy = false;
                match res {
                    Ok((info, was_enabled)) => {
                        this.mitm_ca_info = Some(info);
                        if was_enabled {
                            this.mitm_enabled = false;
                        }
                        (this.on_saved)(None, false, cx);
                        show_hud_toast(
                            if was_enabled {
                                t!(lang, "prefs.mitm.ca.toast_regenerated_disabled")
                            } else {
                                t!(lang, "prefs.mitm.ca.toast_regenerated")
                            },
                            cx,
                        );
                    }
                    Err(ctrl_err) => {
                        (this.on_saved)(Some(format_controller_error(lang, &ctrl_err)), true, cx);
                    }
                }
                restore_window_focus(window, cx);
                cx.notify();
            });
        })
        .detach();
    }
}

fn parse_test_scheme_and_host(raw: &str) -> (bool, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (false, "www.google.com".to_string());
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
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')
            .map(|(ipv6, _)| ipv6)
            .unwrap_or(authority)
    } else if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
        && p.parse::<u16>().is_ok()
    {
        h
    } else {
        authority
    };
    let effective = if host.is_empty() {
        "www.google.com".to_string()
    } else {
        host.to_string()
    };
    (is_plain_http, effective)
}

fn rewrite_value_placeholder(op: HeaderRewriteOp, lang: AppLanguage) -> &'static str {
    match op {
        HeaderRewriteOp::Set => t!(lang, "prefs.mitm.rewrite.placeholder_set"),
        HeaderRewriteOp::Replace => t!(lang, "prefs.mitm.rewrite.placeholder_replace"),
        HeaderRewriteOp::Append => t!(lang, "prefs.mitm.rewrite.placeholder_append"),
        HeaderRewriteOp::Remove => "",
    }
}

fn format_inline_header_error(err: HeaderValidationError, lang: AppLanguage) -> String {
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
