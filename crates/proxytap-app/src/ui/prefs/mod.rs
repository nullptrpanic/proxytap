mod general;
mod mitm;
mod transparent;
mod widgets;

use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::t;
use proxytap_transparent::TransparentStatus;
use proxytap_tray::config::{AppLanguage, HttpConfig, PacConfig};

use crate::platform::show_hud_toast;

use super::i18n::format_controller_error;
use super::tag_input::{commit_port_tokens, commit_tag_tokens, extract_delimited_tokens};
use super::theme::{active_tab_bg, hover_tab_bg, soft_border, success_color};
use super::tooltip::HoverTooltipExt;
use super::window_shell::close_window_deferred;
use super::{NoticeCallback, SharedController};
use general::{GeneralHttpPacState, language_index};
use mitm::{MitmPrefsState, MitmSubTab};
use transparent::TransparentPrefsState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefsTab {
    General,
    Http,
    Pac,
    Transparent,
    Mitm,
}

pub struct PrefsView {
    controller: SharedController,
    on_saved: NoticeCallback,
    tab: PrefsTab,
    language: AppLanguage,
    baseline_language: AppLanguage,
    saving: bool,
    general: GeneralHttpPacState,
    tp: TransparentPrefsState,
    mitm: MitmPrefsState,
    _subscriptions: Vec<Subscription>,
}

/// Shared subscription helper for chip/tag inputs (Applications & Target Hosts in both
/// Transparent Proxy and MITM tabs) that commits tokens on Enter, Blur, or delimiters.
pub(super) fn subscribe_tag_input(
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<PrefsView>,
    is_syncing: impl Fn(&PrefsView) -> bool + 'static,
    set_syncing: impl Fn(&mut PrefsView, bool) + 'static,
    mut target_tags: impl FnMut(&mut PrefsView) -> Option<&mut Vec<String>> + 'static,
) -> Subscription {
    cx.subscribe_in(
        input,
        window,
        move |this, input, event: &InputEvent, window, cx| {
            if is_syncing(this) {
                return;
            }
            match event {
                InputEvent::PressEnter { .. } | InputEvent::Blur => {
                    let raw = input.read(cx).value().to_string();
                    if !raw.trim().is_empty() {
                        if let Some(tags) = target_tags(this) {
                            commit_tag_tokens(tags, &raw);
                        }
                        set_syncing(this, true);
                        input.update(cx, |s, cx| s.set_value("", window, cx));
                        set_syncing(this, false);
                        cx.notify();
                    }
                }
                InputEvent::Change => {
                    let raw = input.read(cx).value().to_string();
                    if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                        if let Some(tags) = target_tags(this) {
                            for tok in tokens {
                                commit_tag_tokens(tags, &tok);
                            }
                        }
                        set_syncing(this, true);
                        input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                        set_syncing(this, false);
                        cx.notify();
                    }
                }
                InputEvent::Focus => {
                    cx.notify();
                }
            }
        },
    )
}

pub(super) fn subscribe_port_tag_input(
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<PrefsView>,
    is_syncing: impl Fn(&PrefsView) -> bool + 'static,
    set_syncing: impl Fn(&mut PrefsView, bool) + 'static,
    mut target_tags: impl FnMut(&mut PrefsView) -> Option<&mut Vec<String>> + 'static,
) -> Subscription {
    cx.subscribe_in(
        input,
        window,
        move |this, input, event: &InputEvent, window, cx| {
            if is_syncing(this) {
                return;
            }
            match event {
                InputEvent::PressEnter { .. } | InputEvent::Blur => {
                    let raw = input.read(cx).value().to_string();
                    if !raw.trim().is_empty() {
                        if let Some(tags) = target_tags(this) {
                            commit_port_tokens(tags, &raw);
                        }
                        set_syncing(this, true);
                        input.update(cx, |s, cx| s.set_value("", window, cx));
                        set_syncing(this, false);
                        cx.notify();
                    }
                }
                InputEvent::Change => {
                    let raw = input.read(cx).value().to_string();
                    if let Some((tokens, remainder)) = extract_delimited_tokens(&raw) {
                        if let Some(tags) = target_tags(this) {
                            for tok in tokens {
                                commit_port_tokens(tags, &tok);
                            }
                        }
                        set_syncing(this, true);
                        input.update(cx, |s, cx| s.set_value(remainder, window, cx));
                        set_syncing(this, false);
                        cx.notify();
                    }
                }
                InputEvent::Focus => {
                    cx.notify();
                }
            }
        },
    )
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
        let mut subscriptions = Vec::new();
        let general = GeneralHttpPacState::new(initial_lang, &mut subscriptions, window, cx);
        let tp = TransparentPrefsState::new(initial_lang, &mut subscriptions, window, cx);
        let mitm = MitmPrefsState::new(initial_lang, &mut subscriptions, window, cx);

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
            baseline_language: initial_lang,
            saving: false,
            general,
            tp,
            mitm,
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
        self.mitm.sub_tab = MitmSubTab::Ca;
        self.mitm.enabled = self.controller.config().mitm.enabled;
        self.refresh_cached_metadata();
        self.refresh_mitm_ca_info_async(window, cx);
        cx.notify();
    }

    pub fn sync_language(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg_lang = self.controller.config().language;
        let user_edited_lang = self.language != self.baseline_language;
        if cfg_lang != self.baseline_language || (!user_edited_lang && self.language != cfg_lang) {
            self.language = cfg_lang;
            self.baseline_language = cfg_lang;
            self.general.language_select.update(cx, |s, cx| {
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
        self.general.log_size_bytes = self.controller.log_size_bytes();
        self.general.pac_last_updated = cfg.pac.last_updated;
        self.general.pac_rule_count = cfg.pac.rule_count;
        self.tp.status = tray_snap.transparent_status;
        self.mitm.enabled = cfg.mitm.enabled;
    }

    pub fn reload_from_controller(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg = self.controller.config();
        let tray_snap = self.controller.tray_snapshot();
        self.language = cfg.language;
        self.baseline_language = cfg.language;
        self.general.launch_at_login = cfg.launch_at_login;
        self.general.log_size_bytes = self.controller.log_size_bytes();
        self.general.pac_last_updated = cfg.pac.last_updated;
        self.general.pac_rule_count = cfg.pac.rule_count;
        self.tp.status = tray_snap.transparent_status;
        self.general.cleared_hint = false;
        self.saving = false;

        self.tp.syncing_inputs = true;
        self.mitm.syncing_inputs = true;

        self.general.language_select.update(cx, |s, cx| {
            s.set_selected_index(Some(language_index(cfg.language)), window, cx);
        });
        self.general.log_dir_input.update(cx, |s, cx| {
            s.set_value(cfg.log_dir.unwrap_or_default(), window, cx)
        });
        self.general.log_max_mb_input.update(cx, |s, cx| {
            s.set_value(cfg.log_max_size_mb.to_string(), window, cx)
        });
        self.general
            .http_host_input
            .update(cx, |s, cx| s.set_value(cfg.http.listen_addr, window, cx));
        self.general.http_port_input.update(cx, |s, cx| {
            s.set_value(cfg.http.port.to_string(), window, cx)
        });
        self.general.pac_port_input.update(cx, |s, cx| {
            s.set_value(cfg.pac.port.to_string(), window, cx)
        });
        self.general
            .gfwlist_url_input
            .update(cx, |s, cx| s.set_value(cfg.pac.gfwlist_url, window, cx));

        self.load_transparent_from_config(cfg.transparent, window, cx);
        self.load_mitm_from_config(cfg.mitm, window, cx);

        self.tp.syncing_inputs = false;
        self.mitm.syncing_inputs = false;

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
        self.general.log_size_bytes = self.controller.log_size_bytes();
        self.general.pac_last_updated = cfg.pac.last_updated;
        self.general.pac_rule_count = cfg.pac.rule_count;
        self.tp.status = tray_snap.transparent_status;
        self.mitm.enabled = cfg.mitm.enabled;
        self.refresh_mitm_ca_info_async(window, cx);
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        self.flush_selected_rule_inputs(window, cx);
        self.flush_selected_server_inputs(cx);
        self.flush_selected_mitm_rule_inputs(window, cx);

        let lang = self.language;

        let http_host = self
            .general
            .http_host_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if http_host.is_empty() {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.http_listen_empty").to_string()),
                true,
                cx,
            );
            return;
        }
        if !proxytap_transparent::is_valid_proxy_host(&http_host) {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.http_listen_invalid").to_string()),
                true,
                cx,
            );
            return;
        }
        let Ok(http_port) = self
            .general
            .http_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
        else {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.http_port_invalid").to_string()),
                true,
                cx,
            );
            return;
        };
        if http_port == 0 {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.http_port_zero").to_string()),
                true,
                cx,
            );
            return;
        }
        let Ok(pac_port) = self
            .general
            .pac_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
        else {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.pac_port_invalid").to_string()),
                true,
                cx,
            );
            return;
        };
        if pac_port == 0 {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.pac_port_zero").to_string()),
                true,
                cx,
            );
            return;
        }
        if http_port == pac_port {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.http_pac_port_conflict").to_string()),
                true,
                cx,
            );
            return;
        }
        let Ok(log_max_mb) = self
            .general
            .log_max_mb_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
        else {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.auto_clear_invalid").to_string()),
                true,
                cx,
            );
            return;
        };

        let gfwlist_url = self
            .general
            .gfwlist_url_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if gfwlist_url.is_empty() {
            (self.on_saved)(
                Some(t!(lang, "prefs.err.gfwlist_url_empty").to_string()),
                true,
                cx,
            );
            return;
        }

        // Validate Transparent Proxy servers & rules and MITM rules before persisting.
        let (default_udp, proxies, rules) = match self.build_validated_transparent_payload(lang) {
            Ok(tuple) => tuple,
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

        let log_dir_raw = self
            .general
            .log_dir_input
            .read(cx)
            .value()
            .trim()
            .to_string();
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
        let launch_at_login = self.general.launch_at_login;
        let default_action = self.tp.default_action;
        let default_proxy_id = self.tp.default_proxy_id.clone();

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
                        default_udp,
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
                            this.baseline_language = lang;
                            (this.on_saved)(None, false, cx);
                            show_hud_toast(t!(lang, "prefs.toast.saved"), cx);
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
}

impl Render for PrefsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let lang = self.language;
        let tp_running = matches!(self.tp.status, TransparentStatus::Running);
        let green = success_color(is_dark);

        let tabs: [(PrefsTab, Icon, &'static str, bool); 5] = [
            (
                PrefsTab::General,
                Icon::new(IconName::Settings),
                t!(lang, "prefs.tab.general"),
                false,
            ),
            (
                PrefsTab::Http,
                Icon::new(IconName::Globe),
                t!(lang, "prefs.tab.http"),
                false,
            ),
            (PrefsTab::Pac, Icon::new(IconName::FileText), "PAC", false),
            (
                PrefsTab::Transparent,
                Icon::new(gpui_kit::assets::IconName::ShieldCheck),
                t!(lang, "prefs.tab.transparent"),
                tp_running,
            ),
            (
                PrefsTab::Mitm,
                Icon::new(gpui_kit::assets::IconName::KeyRound),
                t!(lang, "prefs.tab.mitm"),
                self.mitm.enabled,
            ),
        ];

        let footer_hint = match self.tab {
            PrefsTab::Transparent => t!(lang, "prefs.footer.transparent_hint"),
            PrefsTab::Mitm => t!(lang, "prefs.footer.mitm_hint"),
            _ => t!(lang, "prefs.footer.general_hint"),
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
                                    .id("prefs-footer-hint-tip")
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .truncate()
                                    .full_text_tooltip(footer_hint.to_string(), false)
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
                                    .label(t!(lang, "common.close"))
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
                                        t!(lang, "common.saving")
                                    } else {
                                        t!(lang, "prefs.action.save_apply")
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
