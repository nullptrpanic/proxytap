use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Copy, Editor, EditorState, SelectAll};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{Key, key, t, t_key};
use proxytap_transparent::{
    TransparentBridgeError, TransparentBridgeErrorCode, TransparentError, TransparentStatus,
};
use proxytap_tray::{AppLanguage, ControllerError};

use crate::platform::{
    current_app_bundle_path, open_applications_folder, show_hud_toast, write_clipboard,
};

use super::SharedController;
use super::i18n::{format_controller_error, format_transparent_bridge_error};
use super::window_shell::close_window_deferred;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorSettingsShortcut {
    None,
    NetworkExtensions,
    LoginItems,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertKind {
    /// Proxifier-style wizard when macOS requires approving the Network System Extension.
    ExtensionNeedsApproval,
    /// Guided prompt when SMAppService background daemon requires user approval.
    DaemonNeedsApproval,
    /// Guided prompt when app is launched outside `/Applications`.
    NotInApplications,
    /// Full scrollable, selectable, copyable error detail dialog.
    Error {
        title_key: Key,
        summary_key: Key,
        detail: String,
        settings_shortcut: ErrorSettingsShortcut,
    },
}

impl AlertKind {
    pub fn window_title(&self, lang: AppLanguage) -> &'static str {
        match self {
            AlertKind::ExtensionNeedsApproval => t!(lang, "alert.title.enable_transparent"),
            AlertKind::DaemonNeedsApproval => t!(lang, "alert.title.daemon_permission"),
            AlertKind::NotInApplications => t!(lang, "alert.title.move_application"),
            AlertKind::Error { .. } => t!(lang, "alert.title.error_details"),
        }
    }

    pub fn transparent_error(detail: String) -> Self {
        Self::Error {
            title_key: key!("alert.error.transparent_title"),
            summary_key: key!("alert.error.transparent_summary"),
            detail,
            settings_shortcut: ErrorSettingsShortcut::NetworkExtensions,
        }
    }

    pub fn transparent_version_mismatch(detail: String) -> Self {
        Self::Error {
            title_key: key!("alert.error.transparent_version_mismatch_title"),
            summary_key: key!("alert.error.transparent_version_mismatch_summary"),
            detail,
            settings_shortcut: ErrorSettingsShortcut::NetworkExtensions,
        }
    }

    pub fn daemon_version_mismatch(lang: AppLanguage, detail: &str) -> Self {
        let trimmed = detail.trim();
        let message = if trimmed.is_empty() {
            t!(lang, "error.sysproxy_detail.version_mismatch").to_string()
        } else {
            format!(
                "{}: {trimmed}",
                t!(lang, "error.sysproxy_detail.version_mismatch")
            )
        };
        Self::Error {
            title_key: key!("alert.error.daemon_version_mismatch_title"),
            summary_key: key!("alert.error.daemon_version_mismatch_summary"),
            detail: message,
            settings_shortcut: ErrorSettingsShortcut::LoginItems,
        }
    }

    pub fn for_transparent_bridge_error(lang: AppLanguage, err: &TransparentBridgeError) -> Self {
        let detail = format_transparent_bridge_error(lang, err);
        if err.code == TransparentBridgeErrorCode::ExtensionVersionMismatch {
            Self::transparent_version_mismatch(detail)
        } else {
            Self::transparent_error(detail)
        }
    }

    pub fn for_transparent_controller_error(lang: AppLanguage, err: &ControllerError) -> Self {
        let detail = format_controller_error(lang, err);
        let is_version_mismatch = matches!(
            err,
            ControllerError::Transparent(TransparentError::Bridge(b))
                | ControllerError::TransparentSyncFailed(b)
                if b.code == TransparentBridgeErrorCode::ExtensionVersionMismatch
        );
        if is_version_mismatch {
            Self::transparent_version_mismatch(detail)
        } else {
            Self::transparent_error(detail)
        }
    }

    pub fn general_error(title_key: Key, summary_key: Key, detail: String) -> Self {
        Self::Error {
            title_key,
            summary_key,
            detail,
            settings_shortcut: ErrorSettingsShortcut::None,
        }
    }
}

pub struct AlertView {
    controller: SharedController,
    kind: AlertKind,
    on_tray_sync: Rc<dyn Fn(&mut App)>,
    on_open_logs: Rc<dyn Fn(&mut App)>,
    detail_editor: Entity<EditorState>,
    checking: bool,
    approved_detected: bool,
    _poll_task: Option<Task<()>>,
}

impl AlertView {
    pub fn new(
        controller: SharedController,
        kind: AlertKind,
        on_tray_sync: Rc<dyn Fn(&mut App)>,
        on_open_logs: Rc<dyn Fn(&mut App)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let detail_editor = cx.new(|cx| {
            EditorState::new(window, cx)
                .soft_wrap(true)
                .line_number(false)
                .folding(false)
                .active_line_only_when_focused(false)
        });

        let mut view = Self {
            controller,
            kind: AlertKind::NotInApplications,
            on_tray_sync,
            on_open_logs,
            detail_editor,
            checking: false,
            approved_detected: false,
            _poll_task: None,
        };
        view.set_kind(kind, window, cx);
        view
    }

    pub fn set_kind(&mut self, kind: AlertKind, window: &mut Window, cx: &mut Context<Self>) {
        self.kind = kind.clone();
        self.checking = false;
        self.approved_detected = false;
        self._poll_task = None;

        let lang = self.controller.config().language;
        window.set_window_title(self.kind.window_title(lang));

        match &self.kind {
            AlertKind::Error { detail, .. } => {
                let text = detail.clone();
                self.detail_editor.update(cx, |state, cx| {
                    state.set_value(text, window, cx);
                });
            }
            AlertKind::ExtensionNeedsApproval => {
                // Auto-open System Settings so user lands straight on Login Items & Extensions.
                self.controller.open_network_extension_settings();
                self.start_extension_approval_polling(window, cx);
            }
            AlertKind::DaemonNeedsApproval => {
                self.controller.open_approval_settings();
                self.start_daemon_approval_polling(window, cx);
            }
            AlertKind::NotInApplications => {}
        }
        cx.notify();
    }

    pub fn sync_language(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.controller.config().language;
        window.set_window_title(self.kind.window_title(lang));
        cx.notify();
    }

    fn start_extension_approval_polling(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = Arc::clone(&self.controller);
        self._poll_task = Some(cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let poll_ctrl = Arc::clone(&ctrl);
                let status = cx
                    .background_executor()
                    .spawn(async move { poll_ctrl.transparent_status() })
                    .await;
                let keep_going = weak
                    .update_in(cx, |this, window, cx| {
                        if !matches!(this.kind, AlertKind::ExtensionNeedsApproval) {
                            return false;
                        }
                        match status {
                            TransparentStatus::Stopped
                            | TransparentStatus::Starting
                            | TransparentStatus::Running => {
                                this.recheck_and_activate_extension(window, cx);
                                false
                            }
                            TransparentStatus::NotInApplications => {
                                this.set_kind(AlertKind::NotInApplications, window, cx);
                                false
                            }
                            TransparentStatus::NeedsApproval
                            | TransparentStatus::NotInstalled
                            | TransparentStatus::Error(_) => true,
                        }
                    })
                    .unwrap_or(false);
                if !keep_going {
                    break;
                }
            }
        }));
    }

    fn start_daemon_approval_polling(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = Arc::clone(&self.controller);
        self._poll_task = Some(cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let poll_ctrl = Arc::clone(&ctrl);
                let still_pending = cx
                    .background_executor()
                    .spawn(async move {
                        poll_ctrl.refresh_helper_status();
                        poll_ctrl.tray_snapshot().helper_needs_approval
                    })
                    .await;
                let keep_going = weak
                    .update_in(cx, |this, window, cx| {
                        if !matches!(this.kind, AlertKind::DaemonNeedsApproval) {
                            return false;
                        }
                        if !still_pending {
                            this.approved_detected = true;
                            let lang = this.controller.config().language;
                            (this.on_tray_sync)(cx);
                            show_hud_toast(t!(lang, "alert.daemon.approved_toast"), cx);
                            close_window_deferred(window, cx);
                            return false;
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep_going {
                    break;
                }
            }
        }));
    }

    fn recheck_daemon_approval(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.checking {
            return;
        }
        self.checking = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let still_pending = cx
                .background_executor()
                .spawn(async move {
                    ctrl.refresh_helper_status();
                    ctrl.tray_snapshot().helper_needs_approval
                })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.checking = false;
                let lang = this.controller.config().language;
                (this.on_tray_sync)(cx);
                if still_pending {
                    show_hud_toast(t!(lang, "alert.daemon.not_approved_toast"), cx);
                    cx.notify();
                } else {
                    this.approved_detected = true;
                    show_hud_toast(t!(lang, "alert.daemon.approved_toast"), cx);
                    close_window_deferred(window, cx);
                }
            });
        })
        .detach();
    }

    fn recheck_and_activate_extension(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.checking {
            return;
        }
        self.checking = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.set_transparent_enabled(true) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.checking = false;
                let snapshot = this.controller.tray_snapshot();
                let lang = snapshot.language;
                (this.on_tray_sync)(cx);

                match res {
                    Ok(TransparentStatus::NeedsApproval) => {
                        show_hud_toast(t!(lang, "alert.ext.not_approved_toast"), cx);
                        cx.notify();
                    }
                    Ok(TransparentStatus::NotInApplications) => {
                        this.set_kind(AlertKind::NotInApplications, window, cx);
                    }
                    Ok(TransparentStatus::Error(err)) => {
                        this.set_kind(
                            AlertKind::for_transparent_bridge_error(lang, &err),
                            window,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.approved_detected = true;
                        let toast = if snapshot.enabled {
                            t!(lang, "toast.transparent_on")
                        } else {
                            t!(lang, "alert.ext.approved_armed_toast")
                        };
                        show_hud_toast(toast, cx);
                        close_window_deferred(window, cx);
                    }
                    Err(err) => {
                        this.set_kind(
                            AlertKind::for_transparent_controller_error(lang, &err),
                            window,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }
}

impl Render for AlertView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.controller.config().language;

        match self.kind.clone() {
            AlertKind::ExtensionNeedsApproval => self.render_extension_wizard(lang, &theme, cx),
            AlertKind::DaemonNeedsApproval => self.render_daemon_approval(lang, &theme, cx),
            AlertKind::NotInApplications => self.render_not_in_applications(lang, &theme, cx),
            AlertKind::Error {
                title_key,
                summary_key,
                detail,
                settings_shortcut,
            } => self.render_error_dialog(
                lang,
                &theme,
                t_key(lang, title_key),
                t_key(lang, summary_key),
                detail,
                settings_shortcut,
                cx,
            ),
        }
    }
}

impl AlertView {
    fn render_extension_wizard(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let dot_color: Hsla = if self.approved_detected {
            if is_dark {
                rgb(0x5CE09A).into()
            } else {
                rgb(0x16A34A).into()
            }
        } else if is_dark {
            rgb(0xFBBF24).into()
        } else {
            rgb(0xD97706).into()
        };

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap_3p5()
                            .child(
                                div()
                                    .w(px(44.))
                                    .h(px(44.))
                                    .rounded(px(12.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.sidebar)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(
                                        Icon::new(IconName::Network)
                                            .size(px(22.))
                                            .text_color(theme.primary),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .child(t!(lang, "alert.ext.heading")),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "alert.ext.body")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.sidebar)
                            .p_3p5()
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .child(step_row("1", t!(lang, "alert.ext.step_1"), theme))
                            .child(step_row("2", t!(lang, "alert.ext.step_2"), theme))
                            .child(step_row("3", t!(lang, "alert.ext.step_3"), theme)),
                    )
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.sidebar)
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
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .w(px(7.))
                                            .h(px(7.))
                                            .rounded_full()
                                            .bg(dot_color),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(if self.checking {
                                                t!(lang, "alert.ext.status_enabling")
                                            } else if self.approved_detected {
                                                t!(lang, "alert.ext.status_approved")
                                            } else {
                                                t!(lang, "alert.ext.status_waiting")
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground.opacity(0.8))
                                    .child(t!(lang, "alert.ext.auto_check_hint")),
                            ),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_5()
                    .py_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        Button::new("alert-ext-later")
                            .label(t!(lang, "common.later"))
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("alert-ext-recheck")
                                    .label(if self.checking {
                                        t!(lang, "common.checking")
                                    } else {
                                        t!(lang, "alert.action.recheck")
                                    })
                                    .disabled(self.checking)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.recheck_and_activate_extension(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("alert-ext-open-settings")
                                    .primary()
                                    .label(t!(lang, "common.open_system_settings"))
                                    .on_click(cx.listener(|this, _, _window, _cx| {
                                        this.controller.open_network_extension_settings();
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_daemon_approval(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap_3p5()
                            .child(
                                div()
                                    .w(px(44.))
                                    .h(px(44.))
                                    .rounded(px(12.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.sidebar)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(
                                        Icon::new(IconName::Settings)
                                            .size(px(22.))
                                            .text_color(theme.primary),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .child(t!(lang, "alert.daemon.heading")),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "alert.daemon.body")),
                                    ),
                            ),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_5()
                    .py_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        Button::new("alert-daemon-later")
                            .min_w(px(80.))
                            .label(t!(lang, "common.later"))
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("alert-daemon-recheck")
                                    .label(if self.checking {
                                        t!(lang, "common.checking")
                                    } else {
                                        t!(lang, "alert.action.recheck")
                                    })
                                    .disabled(self.checking)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.recheck_daemon_approval(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("alert-daemon-open")
                                    .primary()
                                    .label(t!(lang, "alert.daemon.open_login_items"))
                                    .on_click(cx.listener(|this, _, _window, _cx| {
                                        this.controller.open_approval_settings();
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_not_in_applications(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let current_path = current_app_bundle_path();
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap_3p5()
                            .child(
                                div()
                                    .w(px(44.))
                                    .h(px(44.))
                                    .rounded(px(12.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.sidebar)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(
                                        Icon::new(IconName::Folder)
                                            .size(px(22.))
                                            .text_color(theme.primary),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .child(t!(lang, "alert.apps.heading")),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "alert.apps.body")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.sidebar)
                            .p_3()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(t!(lang, "alert.apps.current_location")),
                            )
                            .child(
                                div()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(current_path),
                            ),
                    ),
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
                        Button::new("alert-apps-later")
                            .min_w(px(80.))
                            .label(t!(lang, "common.later"))
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("alert-apps-finder")
                            .primary()
                            .label(t!(lang, "alert.apps.open_finder"))
                            .on_click(cx.listener(|_this, _, _window, _cx| {
                                open_applications_folder();
                            })),
                    ),
            )
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_error_dialog(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        title: &'static str,
        summary: &'static str,
        detail: String,
        settings_shortcut: ErrorSettingsShortcut,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let copy_menu_label = t!(lang, "common.copy");
        let select_all_menu_label = t!(lang, "common.select_all");
        let detail_for_copy = detail;

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_3p5()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap_3p5()
                            .child(
                                div()
                                    .w(px(42.))
                                    .h(px(42.))
                                    .rounded(px(10.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.sidebar)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .text_base()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(theme.danger)
                                    .child("!"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(summary),
                                    ),
                            ),
                    )
                    .child(
                        // Full soft-wrapped, scrollable, selectable read-only Editor box:
                        // long system errors are never clipped and can be dragged/copied freely.
                        div()
                            .flex_1()
                            .min_h(px(120.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.sidebar)
                            .overflow_hidden()
                            .child(
                                Editor::new(&self.detail_editor)
                                    .readonly(true)
                                    .appearance(false)
                                    .bordered(false)
                                    .size_full()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .context_menu(move |menu, _, _| {
                                        menu.menu(copy_menu_label, Box::new(Copy))
                                            .menu(select_all_menu_label, Box::new(SelectAll))
                                    }),
                            ),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_5()
                    .py_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("alert-err-copy")
                                    .label(t!(lang, "alert.error.copy_button"))
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&detail_for_copy);
                                        show_hud_toast(t!(lang, "alert.error.copied_toast"), cx);
                                    })),
                            )
                            .child(
                                Button::new("alert-err-logs")
                                    .label(t!(lang, "alert.error.view_logs"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        (this.on_open_logs)(cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(
                                settings_shortcut == ErrorSettingsShortcut::NetworkExtensions,
                                |el| {
                                    el.child(
                                        Button::new("alert-err-settings")
                                            .label(t!(lang, "alert.error.open_settings"))
                                            .on_click(cx.listener(|this, _, _window, _cx| {
                                                this.controller.open_network_extension_settings();
                                            })),
                                    )
                                },
                            )
                            .when(
                                settings_shortcut == ErrorSettingsShortcut::LoginItems,
                                |el| {
                                    el.child(
                                        Button::new("alert-err-login-items")
                                            .label(t!(lang, "alert.daemon.open_login_items"))
                                            .on_click(cx.listener(|this, _, _window, _cx| {
                                                this.controller.open_approval_settings();
                                            })),
                                    )
                                },
                            )
                            .child(
                                Button::new("alert-err-ok")
                                    .min_w(px(72.))
                                    .primary()
                                    .label(t!(lang, "common.ok"))
                                    .on_click(cx.listener(|_this, _, window, cx| {
                                        close_window_deferred(window, cx);
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }
}

fn step_row(num: &'static str, text: &'static str, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .flex()
        .items_start()
        .gap_2p5()
        .child(
            div()
                .w(px(20.))
                .h(px(20.))
                .rounded_full()
                .bg(theme.primary)
                .text_color(theme.primary_foreground)
                .flex()
                .items_center()
                .justify_center()
                .flex_shrink_0()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .child(num),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .pt_0p5()
                .text_xs()
                .text_color(theme.foreground)
                .child(text),
        )
}
