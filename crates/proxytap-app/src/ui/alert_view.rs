use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Copy, Editor, EditorState, SelectAll};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_transparent::TransparentStatus;
use proxytap_tray::AppLanguage;

use crate::platform::{
    current_app_bundle_path, open_applications_folder, show_hud_toast, write_clipboard,
};

use super::SharedController;
use super::i18n::{format_controller_error, format_transparent_detail, tr};
use super::window_shell::close_window_deferred;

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
        title_zh: String,
        title_en: String,
        summary_zh: String,
        summary_en: String,
        detail: String,
        show_extension_settings: bool,
    },
}

impl AlertKind {
    pub fn window_title(&self, lang: AppLanguage) -> &'static str {
        match self {
            AlertKind::ExtensionNeedsApproval => {
                tr(lang, "启用透明代理", "Enable Transparent Proxy")
            }
            AlertKind::DaemonNeedsApproval => tr(lang, "系统代理权限", "System Proxy Permission"),
            AlertKind::NotInApplications => tr(lang, "移动应用位置", "Move Application"),
            AlertKind::Error { .. } => tr(lang, "错误详情", "Error Details"),
        }
    }

    pub fn transparent_error(detail: String) -> Self {
        Self::Error {
            title_zh: "无法启动透明代理系统扩展".to_string(),
            title_en: "Unable to Start Transparent Proxy Extension".to_string(),
            summary_zh: "macOS 拒绝或未能加载透明代理网络扩展。你可以完整阅读或复制下方原始错误信息，或直接打开系统设置检查扩展授权。".to_string(),
            summary_en: "macOS failed to load or start the network extension. Read or copy the full error below, or open System Settings to check permissions.".to_string(),
            detail,
            show_extension_settings: true,
        }
    }

    pub fn general_error(
        title_zh: impl Into<String>,
        title_en: impl Into<String>,
        summary_zh: impl Into<String>,
        summary_en: impl Into<String>,
        detail: String,
    ) -> Self {
        Self::Error {
            title_zh: title_zh.into(),
            title_en: title_en.into(),
            summary_zh: summary_zh.into(),
            summary_en: summary_en.into(),
            detail,
            show_extension_settings: false,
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
                            show_hud_toast(
                                tr(
                                    lang,
                                    "后台助手已批准，系统代理已生效",
                                    "Background helper approved — system proxy active",
                                ),
                                cx,
                            );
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
                    show_hud_toast(
                        tr(
                            lang,
                            "系统尚未检测到批准，请在「允许在后台」中开启 ProxyTap",
                            "Not approved yet — allow ProxyTap in the Background",
                        ),
                        cx,
                    );
                    cx.notify();
                } else {
                    this.approved_detected = true;
                    show_hud_toast(
                        tr(
                            lang,
                            "后台助手已批准，系统代理已生效",
                            "Background helper approved — system proxy active",
                        ),
                        cx,
                    );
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
                        show_hud_toast(
                            tr(
                                lang,
                                "系统尚未检测到批准，请在「网络扩展」中开启 ProxyTap",
                                "Not approved yet — turn on ProxyTap in Network Extensions",
                            ),
                            cx,
                        );
                        cx.notify();
                    }
                    Ok(TransparentStatus::NotInApplications) => {
                        this.set_kind(AlertKind::NotInApplications, window, cx);
                    }
                    Ok(TransparentStatus::Error(err_msg)) => {
                        this.set_kind(
                            AlertKind::transparent_error(format_transparent_detail(lang, &err_msg)),
                            window,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.approved_detected = true;
                        let toast = if snapshot.enabled {
                            tr(lang, "透明代理已开启", "Transparent Proxy Turned On")
                        } else {
                            tr(
                                lang,
                                "透明代理已批准（开启主开关后自动生效）",
                                "Transparent Proxy approved (activates when ProxyTap turns on)",
                            )
                        };
                        show_hud_toast(toast, cx);
                        close_window_deferred(window, cx);
                    }
                    Err(err) => {
                        this.set_kind(
                            AlertKind::transparent_error(format_controller_error(lang, &err)),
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
                title_zh,
                title_en,
                summary_zh,
                summary_en,
                detail,
                show_extension_settings,
            } => self.render_error_dialog(
                lang,
                &theme,
                if lang == AppLanguage::Zh {
                    title_zh
                } else {
                    title_en
                },
                if lang == AppLanguage::Zh {
                    summary_zh
                } else {
                    summary_en
                },
                detail,
                show_extension_settings,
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
                                            .child(tr(
                                                lang,
                                                "需要在系统设置中允许 ProxyTap 网络扩展",
                                                "Allow ProxyTap Network Extension in System Settings",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "已为你打开系统设置。请按以下步骤开启 ProxyTap 开关，批准后将自动启动透明代理（无需重启应用）。",
                                                "System Settings has been opened. Enable ProxyTap below and transparent proxy will start automatically.",
                                            )),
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
                            .child(step_row(
                                "1",
                                tr(
                                    lang,
                                    "前往「系统设置 → 通用 → 登录项与扩展 → 扩展 → 网络扩展」",
                                    "Go to System Settings → General → Login Items & Extensions → Network Extensions",
                                ),
                                theme,
                            ))
                            .child(step_row(
                                "2",
                                tr(
                                    lang,
                                    "点击「网络扩展」右侧的 ⓘ 按钮，开启 ProxyTap 开关并验证密码或 Touch ID",
                                    "Click the ⓘ button next to Network Extensions, enable ProxyTap, and authenticate",
                                ),
                                theme,
                            ))
                            .child(step_row(
                                "3",
                                tr(
                                    lang,
                                    "批准后本窗口会自动检测并启动，也可点击下方「我已批准，重新检查」",
                                    "This window checks automatically, or click “Check Again” below once enabled",
                                ),
                                theme,
                            )),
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
                                                tr(
                                                    lang,
                                                    "正在启用扩展…若弹出「添加代理配置」请点击「允许」",
                                                    "Enabling extension… click Allow on the macOS prompt",
                                                )
                                            } else if self.approved_detected {
                                                tr(lang, "已检测到批准，正在启动…", "Approved! Starting…")
                                            } else {
                                                tr(lang, "等待在系统设置中批准…", "Waiting for approval…")
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground.opacity(0.8))
                                    .child(tr(lang, "每 2 秒自动检测", "Auto-checking every 2s")),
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
                            .label(tr(lang, "稍后", "Later"))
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
                                        tr(lang, "检查中…", "Checking…")
                                    } else {
                                        tr(lang, "我已批准，重新检查", "Check Again")
                                    })
                                    .disabled(self.checking)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.recheck_and_activate_extension(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("alert-ext-open-settings")
                                    .primary()
                                    .label(tr(lang, "打开系统设置", "Open System Settings"))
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
                                            .child(tr(
                                                lang,
                                                "需要批准 ProxyTap 后台助手以自动切换系统代理",
                                                "Allow ProxyTap Background Helper to Switch System Proxy",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "本地 HTTP / PAC 代理已在运行，但 macOS 尚未允许 ProxyTap 后台助手修改网络代理设置。请在「系统设置 → 通用 → 登录项与扩展 → 允许在后台」中开启 ProxyTap。",
                                                "The local HTTP/PAC engine is running, but macOS has not approved the background helper yet. Enable ProxyTap under System Settings → General → Login Items & Extensions → Allow in the Background.",
                                            )),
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
                            .label(tr(lang, "稍后", "Later"))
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
                                        tr(lang, "检查中…", "Checking…")
                                    } else {
                                        tr(lang, "我已批准，重新检查", "Check Again")
                                    })
                                    .disabled(self.checking)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.recheck_daemon_approval(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("alert-daemon-open")
                                    .primary()
                                    .label(tr(lang, "打开登录项设置", "Open Login Items Settings"))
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
                                            .child(tr(
                                                lang,
                                                "请先将 ProxyTap.app 移至「应用程序」文件夹",
                                                "Move ProxyTap.app to /Applications First",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(
                                                lang,
                                                "macOS 安全策略要求包含网络系统扩展的应用必须从 /Applications 启动。请拖入应用程序文件夹后重新打开 ProxyTap。",
                                                "macOS requires apps with Network System Extensions to run from /Applications. Drag ProxyTap.app there and relaunch.",
                                            )),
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
                                    .child(tr(lang, "当前运行路径", "Current Location")),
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
                            .label(tr(lang, "稍后", "Later"))
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("alert-apps-finder")
                            .primary()
                            .label(tr(
                                lang,
                                "在访达中打开 /Applications",
                                "Open /Applications in Finder",
                            ))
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
        title: String,
        summary: String,
        detail: String,
        show_extension_settings: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let copy_menu_label = tr(lang, "复制", "Copy");
        let select_all_menu_label = tr(lang, "全选", "Select All");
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
                                    .label(tr(lang, "复制错误详情", "Copy Error"))
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&detail_for_copy);
                                        show_hud_toast(
                                            tr(lang, "已复制错误详情", "Copied error details"),
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new("alert-err-logs")
                                    .label(tr(lang, "查看日志…", "Show Logs…"))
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
                            .when(show_extension_settings, |el| {
                                el.child(
                                    Button::new("alert-err-settings")
                                        .label(tr(lang, "打开系统设置", "Open Settings"))
                                        .on_click(cx.listener(|this, _, _window, _cx| {
                                            this.controller.open_network_extension_settings();
                                        })),
                                )
                            })
                            .child(
                                Button::new("alert-err-ok")
                                    .min_w(px(72.))
                                    .primary()
                                    .label(tr(lang, "好", "OK"))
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
