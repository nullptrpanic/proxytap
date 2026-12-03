use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Disableable, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::CaTrustStatus;
use proxytap_tray::config::AppLanguage;

use crate::platform::{show_hud_toast, write_clipboard};

use super::super::super::i18n::format_controller_error;
use super::super::super::theme::{
    elevated_card_bg, section_card_bg, soft_border, soft_pill_bg, success_color, warning_color,
};
use super::super::super::tooltip::HoverTooltipExt;
use super::super::super::window_shell::restore_window_focus;
use super::super::PrefsView;
use super::super::widgets::summary_card;
use super::MitmSubTab;

impl PrefsView {
    pub(in crate::ui::prefs) fn refresh_mitm_ca_info_async(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ctrl = std::sync::Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let (res, revoked) = cx
                .background_executor()
                .spawn(async move {
                    let revoked = ctrl.verify_mitm_ca_or_disable();
                    let info = ctrl.ensure_mitm_ca();
                    (info, revoked)
                })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| {
                if let Ok(info) = res {
                    let trusted = info.trust_status == CaTrustStatus::Trusted;
                    this.mitm.ca_info = Some(info);
                    if !trusted && (revoked || this.mitm.enabled) {
                        this.mitm.enabled = false;
                        this.mitm.sub_tab = MitmSubTab::Ca;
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

    /// Renders the 10-year Root CA management card.
    pub(super) fn render_mitm_ca_view(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let ca_trusted = self.is_mitm_ca_trusted();

        let (trust_color, trust_label) = match self.mitm.ca_info.as_ref().map(|i| i.trust_status) {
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
            .mitm
            .ca_info
            .as_ref()
            .map(|i| {
                format!(
                    "{} ～ {}",
                    i.metadata.not_before_date, i.metadata.not_after_date
                )
            })
            .unwrap_or_else(|| t!(lang, "prefs.mitm.ca.validity_10y").to_string());
        let fingerprint = self
            .mitm
            .ca_info
            .as_ref()
            .map(|i| i.metadata.sha256_fingerprint.clone())
            .unwrap_or_else(|| "—".to_string());
        let cert_path_display = self
            .mitm
            .ca_info
            .as_ref()
            .map(|i| i.cert_path.display().to_string())
            .unwrap_or_else(|| self.controller.mitm_ca_cert_path().display().to_string());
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
                    .when(self.mitm.enabled && !ca_trusted, |el| {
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
                                            .disabled(self.mitm.ca_busy)
                                            .label(if self.mitm.ca_busy {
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
                                            .disabled(self.mitm.ca_busy)
                                            .label(t!(lang, "prefs.mitm.ca.action_open_keychain"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.open_mitm_ca_in_keychain(window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-export")
                                            .small()
                                            .disabled(self.mitm.ca_busy)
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
                                            .disabled(self.mitm.ca_busy)
                                            .label(t!(lang, "prefs.mitm.ca.action_copy_env"))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let ctrl = Arc::clone(&this.controller);
                                                let lang = this.language;
                                                cx.spawn_in(window, async move |_weak, cx| {
                                                    let cmd = cx
                                                        .background_executor()
                                                        .spawn(async move {
                                                            ctrl.mitm_terminal_trust_env_command()
                                                        })
                                                        .await;
                                                    let _ = cx.update(|_window, cx| {
                                                        write_clipboard(&cmd);
                                                        show_hud_toast(
                                                            t!(
                                                                lang,
                                                                "prefs.mitm.ca.toast_env_copied"
                                                            ),
                                                            cx,
                                                        );
                                                    });
                                                })
                                                .detach();
                                            })),
                                    )
                                    .child(
                                        Button::new("mitm-ca-regen")
                                            .small()
                                            .disabled(self.mitm.ca_busy)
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
                                            .id("mitm-ca-cert-path-tip")
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .full_text_tooltip(cert_path_display.clone(), true)
                                            .child(cert_path_display),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn install_mitm_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm.ca_busy {
            return;
        }
        self.mitm.ca_busy = true;
        cx.notify();

        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.install_and_trust_mitm_ca() })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.mitm.ca_busy = false;
                match res {
                    Ok(info) => {
                        let trusted = info.trust_status == CaTrustStatus::Trusted;
                        this.mitm.ca_info = Some(info);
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
                        (this.on_saved)(Some(format_controller_error(lang, &err)), true, cx);
                    }
                }
                restore_window_focus(window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn open_mitm_ca_in_keychain(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.open_mitm_ca_in_keychain() })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| {
                match res {
                    Ok(info) => {
                        this.mitm.ca_info = Some(info);
                        show_hud_toast(t!(lang, "prefs.mitm.ca.toast_opened_keychain"), cx);
                    }
                    Err(err) => {
                        (this.on_saved)(Some(format_controller_error(lang, &err)), true, cx);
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
        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.export_mitm_ca_cert(&dir) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(saved) => {
                        let msg = tf!(lang, "prefs.mitm.ca.toast_exported", path = saved.display());
                        show_hud_toast(&msg, cx);
                    }
                    Err(err) => {
                        (this.on_saved)(Some(format_controller_error(lang, &err)), true, cx);
                    }
                }
                restore_window_focus(window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn regenerate_mitm_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mitm.ca_busy {
            return;
        }
        self.mitm.ca_busy = true;
        cx.notify();

        let ctrl = std::sync::Arc::clone(&self.controller);
        let lang = self.language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.regenerate_mitm_ca() })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.mitm.ca_busy = false;
                match res {
                    Ok((info, was_enabled)) => {
                        this.mitm.ca_info = Some(info);
                        if was_enabled {
                            this.mitm.enabled = false;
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
