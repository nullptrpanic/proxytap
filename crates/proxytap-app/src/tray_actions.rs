use std::sync::Arc;

use gpui_kit::App;
use proxytap_i18n::{key, t, tf};
use proxytap_transparent::TransparentStatus;
use proxytap_tray::config::ProxyMode;
use proxytap_tray::{ControllerError, MitmToggleOutcome, TrayEvent, TraySnapshot};

use crate::platform::{read_clipboard, show_hud_toast, write_clipboard};
use crate::ui::alert_view::AlertKind;
use crate::ui::i18n::format_controller_error;
use crate::ui::pac_rules_view::PacTab;
use crate::ui::prefs::PrefsTab;
use crate::ui::window_shell::WindowTarget;
use crate::ui::{Banner, SharedController};
use crate::window_manager::{
    AppServices, open_or_focus_window, refresh_pac_window_in_place, sync_tray_and_windows,
};

/// Refresh local state immediately, but announce success only after IPC completes.
fn spawn_two_stage_action<W, S, F>(
    services: &AppServices,
    work: W,
    on_success: S,
    on_finish: F,
    cx: &mut App,
) where
    W: FnOnce(SharedController, Box<dyn FnOnce() + Send>) -> Result<(), ControllerError>
        + Send
        + 'static,
    S: FnOnce(&TraySnapshot, &mut App) + 'static,
    F: FnOnce(Result<(), ControllerError>, &TraySnapshot, &AppServices, &mut App) + 'static,
{
    let (ready_tx, ready_rx) = async_channel::bounded::<()>(1);

    let fast_services = services.clone();
    cx.spawn(async move |cx| {
        if ready_rx.recv().await.is_ok() {
            cx.update(|cx| {
                sync_tray_and_windows(&fast_services, cx);
            });
        }
    })
    .detach();

    let bg_services = services.clone();
    let task_ctrl = Arc::clone(&services.controller);
    cx.spawn(async move |cx| {
        let res = cx
            .background_executor()
            .spawn(async move {
                work(
                    task_ctrl,
                    Box::new(move || {
                        let _ = ready_tx.try_send(());
                    }),
                )
            })
            .await;
        cx.update(|cx| {
            sync_tray_and_windows(&bg_services, cx);
            let snapshot = bg_services.controller.tray_snapshot();
            if res.is_ok()
                && snapshot.daemon_version_mismatch.is_none()
                && !snapshot.helper_needs_approval
                && !bg_services.controller.has_pending_proxy_recovery()
            {
                on_success(&snapshot, cx);
            }
            on_finish(res, &snapshot, &bg_services, cx);
        });
    })
    .detach();
}

pub fn handle_tray_event(event: TrayEvent, services: &AppServices, cx: &mut App) {
    match event {
        TrayEvent::MenuOpened => {
            let bg_services = services.clone();
            let task_ctrl = Arc::clone(&services.controller);
            cx.spawn(async move |cx| {
                let before = task_ctrl.tray_snapshot();
                cx.background_executor()
                    .spawn(async move { task_ctrl.refresh_helper_status() })
                    .await;
                let after = bg_services.controller.tray_snapshot();
                if before != after {
                    cx.update(|cx| {
                        sync_tray_and_windows(&bg_services, cx);
                    });
                }
            })
            .detach();
        }
        TrayEvent::OpenApprovalSettings => {
            open_or_focus_window(
                WindowTarget::Alert(AlertKind::DaemonNeedsApproval),
                None,
                services,
                cx,
            );
        }
        TrayEvent::ToggleEnabled => {
            spawn_two_stage_action(
                services,
                |ctrl, on_ready| ctrl.toggle_enabled_with_progress(on_ready),
                |snapshot, cx| {
                    let label = if snapshot.enabled {
                        t!(snapshot.language, "toast.proxytap_on")
                    } else {
                        t!(snapshot.language, "toast.proxytap_off")
                    };
                    show_hud_toast(label, cx);
                },
                |res, snapshot, services, cx| {
                    if let Err(err) = res {
                        let detail = format_controller_error(snapshot.language, &err);
                        if matches!(err, ControllerError::NoServerSelected) {
                            open_or_focus_window(
                                WindowTarget::Servers,
                                Some(Banner {
                                    text: detail,
                                    is_error: true,
                                }),
                                services,
                                cx,
                            );
                        } else {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    key!("alert.error.toggle_proxy_title"),
                                    if !snapshot.enabled
                                        && matches!(err, ControllerError::Transparent(_))
                                    {
                                        key!("alert.error.toggle_proxy_stop_pending")
                                    } else {
                                        key!("alert.error.toggle_proxy_summary")
                                    },
                                    detail,
                                )),
                                None,
                                services,
                                cx,
                            );
                        }
                    } else if let Some(detail) = snapshot.daemon_version_mismatch.as_deref() {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::daemon_version_mismatch(
                                snapshot.language,
                                detail,
                            )),
                            None,
                            services,
                            cx,
                        );
                    }
                },
                cx,
            );
        }
        TrayEvent::ToggleMitm => {
            trigger_toggle_mitm(services, cx);
        }
        TrayEvent::SetMode(mode) => {
            spawn_two_stage_action(
                services,
                move |ctrl, on_ready| ctrl.set_mode_with_progress(mode, on_ready),
                move |snapshot, cx| {
                    let lang = snapshot.language;
                    let msg = match mode {
                        ProxyMode::Pac => t!(lang, "toast.mode_pac"),
                        ProxyMode::Global => t!(lang, "toast.mode_global"),
                    };
                    show_hud_toast(msg, cx);
                },
                |res, snapshot, services, cx| {
                    if let Err(err) = res {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::general_error(
                                key!("alert.error.switch_mode_title"),
                                key!("alert.error.switch_mode_summary"),
                                format_controller_error(snapshot.language, &err),
                            )),
                            None,
                            services,
                            cx,
                        );
                    } else if let Some(detail) = snapshot.daemon_version_mismatch.as_deref() {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::daemon_version_mismatch(
                                snapshot.language,
                                detail,
                            )),
                            None,
                            services,
                            cx,
                        );
                    }
                },
                cx,
            );
        }
        TrayEvent::SelectServer(id) => {
            let bg_services = services.clone();
            let task_ctrl = Arc::clone(&services.controller);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { task_ctrl.select_server(&id) })
                    .await;
                cx.update(|cx| {
                    sync_tray_and_windows(&bg_services, cx);
                    let snapshot = bg_services.controller.tray_snapshot();
                    match res {
                        Ok(()) => {
                            if let Some(label) = snapshot.selected_server_label.as_deref() {
                                let msg =
                                    tf!(snapshot.language, "toast.server_switched", label = label);
                                show_hud_toast(&msg, cx);
                            }
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    key!("alert.error.switch_server_title"),
                                    key!("alert.error.switch_server_summary"),
                                    format_controller_error(snapshot.language, &err),
                                )),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::ImportFromClipboard => {
            // Read clipboard on main thread, then parse & persist off-thread so `op_lock`
            // can never block the AppKit main runloop.
            let raw_opt = read_clipboard();
            let bg_services = services.clone();
            let task_ctrl = Arc::clone(&services.controller);
            cx.spawn(async move |cx| {
                let res = match raw_opt {
                    Some(raw) => Some(
                        cx.background_executor()
                            .spawn(async move { task_ctrl.import_ss_url(&raw) })
                            .await,
                    ),
                    None => None,
                };
                cx.update(|cx| {
                    sync_tray_and_windows(&bg_services, cx);
                    let lang = bg_services.controller.tray_snapshot().language;
                    let banner = match res {
                        Some(Ok(srv)) => Banner {
                            text: tf!(lang, "toast.server_imported", label = srv.display_label()),
                            is_error: false,
                        },
                        Some(Err(err)) => Banner {
                            text: format_controller_error(lang, &err),
                            is_error: true,
                        },
                        None => Banner {
                            text: t!(lang, "toast.clipboard_no_text").to_string(),
                            is_error: true,
                        },
                    };
                    open_or_focus_window(WindowTarget::Servers, Some(banner), &bg_services, cx);
                });
            })
            .detach();
        }
        TrayEvent::UpdateGfwlist => {
            let bg_services = services.clone();
            let task_ctrl = Arc::clone(&services.controller);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { task_ctrl.update_gfwlist() })
                    .await;
                cx.update(|cx| {
                    let lang = bg_services.controller.config().language;
                    match res {
                        Ok((ts, count)) => {
                            refresh_pac_window_in_place(&bg_services.windows, cx);
                            let msg = tf!(lang, "toast.gfwlist_updated", ts = ts, count = count);
                            show_hud_toast(&msg, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    key!("alert.error.update_gfwlist_title"),
                                    key!("alert.error.update_gfwlist_summary"),
                                    format_controller_error(lang, &err),
                                )),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::ToggleSystemProxy => {
            let target_enabled = !services.controller.tray_snapshot().system_proxy_enabled;
            spawn_two_stage_action(
                services,
                move |ctrl, on_ready| {
                    ctrl.set_system_proxy_enabled_with_progress(target_enabled, on_ready)
                },
                move |snapshot, cx| {
                    let lang = snapshot.language;
                    let toast = if !target_enabled {
                        t!(lang, "toast.system_proxy_off")
                    } else if !snapshot.enabled {
                        t!(lang, "toast.system_proxy_armed")
                    } else {
                        t!(lang, "toast.system_proxy_on")
                    };
                    show_hud_toast(toast, cx);
                },
                |res, snapshot, services, cx| {
                    if let Err(err) = res {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::general_error(
                                key!("alert.error.toggle_sysproxy_title"),
                                key!("alert.error.toggle_sysproxy_summary"),
                                format_controller_error(snapshot.language, &err),
                            )),
                            None,
                            services,
                            cx,
                        );
                    } else if let Some(detail) = snapshot.daemon_version_mismatch.as_deref() {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::daemon_version_mismatch(
                                snapshot.language,
                                detail,
                            )),
                            None,
                            services,
                            cx,
                        );
                    }
                },
                cx,
            );
        }
        TrayEvent::ToggleTransparentProxy => {
            let snap = services.controller.tray_snapshot();
            let target_enabled = if matches!(
                snap.transparent_status,
                TransparentStatus::NeedsApproval
                    | TransparentStatus::NotInApplications
                    | TransparentStatus::NotInstalled
                    | TransparentStatus::Error(_)
            ) {
                // Extension is disabled in System Settings or not yet authorized:
                // clicking should re-enable and open the guidance wizard instead of toggling off.
                true
            } else {
                !snap.transparent_enabled
            };
            let bg_services = services.clone();
            let task_ctrl = Arc::clone(&services.controller);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { task_ctrl.set_transparent_enabled(target_enabled) })
                    .await;
                cx.update(|cx| {
                    sync_tray_and_windows(&bg_services, cx);
                    let snapshot = bg_services.controller.tray_snapshot();
                    let lang = snapshot.language;
                    match res {
                        Ok(TransparentStatus::NeedsApproval) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::ExtensionNeedsApproval),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                        Ok(TransparentStatus::NotInApplications) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::NotInApplications),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                        Ok(TransparentStatus::Error(err)) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::for_transparent_bridge_error(
                                    lang, &err,
                                )),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                        Ok(_) => {
                            let toast = if !target_enabled {
                                t!(lang, "toast.transparent_off")
                            } else if !snapshot.enabled {
                                t!(lang, "toast.transparent_armed")
                            } else {
                                t!(lang, "toast.transparent_on")
                            };
                            show_hud_toast(toast, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::for_transparent_controller_error(
                                    lang, &err,
                                )),
                                None,
                                &bg_services,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::CopyShellCommand => {
            let lang = services.controller.config().language;
            write_clipboard(&services.controller.shell_export_command());
            show_hud_toast(t!(lang, "toast.shell_cmd_copied"), cx);
        }
        TrayEvent::OpenTrafficPanel => {
            open_or_focus_window(WindowTarget::Traffic, None, services, cx);
        }
        TrayEvent::OpenServers => {
            open_or_focus_window(WindowTarget::Servers, None, services, cx);
        }
        TrayEvent::OpenPacOverview => {
            open_or_focus_window(WindowTarget::Pac(PacTab::Overview), None, services, cx);
        }
        TrayEvent::OpenPacRules => {
            open_or_focus_window(WindowTarget::Pac(PacTab::UserRules), None, services, cx);
        }
        TrayEvent::OpenPreferences => {
            open_or_focus_window(
                WindowTarget::Preferences(PrefsTab::General),
                None,
                services,
                cx,
            );
        }
        TrayEvent::OpenLogs => {
            open_or_focus_window(WindowTarget::Logs, None, services, cx);
        }
        TrayEvent::OpenAbout => {
            open_or_focus_window(WindowTarget::About, None, services, cx);
        }
        TrayEvent::Quit => {
            cx.quit();
        }
    }
}

pub fn trigger_toggle_mitm(services: &AppServices, cx: &mut App) {
    let bg_services = services.clone();
    let task_ctrl = Arc::clone(&services.controller);
    cx.spawn(async move |cx| {
        let res = cx
            .background_executor()
            .spawn(async move { task_ctrl.toggle_mitm() })
            .await;
        cx.update(|cx| {
            sync_tray_and_windows(&bg_services, cx);
            let lang = bg_services.controller.tray_snapshot().language;
            match res {
                Ok(MitmToggleOutcome::Enabled) => {
                    show_hud_toast(t!(lang, "toast.mitm_on"), cx);
                }
                Ok(MitmToggleOutcome::Disabled) => {
                    show_hud_toast(t!(lang, "toast.mitm_off"), cx);
                }
                Ok(MitmToggleOutcome::RequiresCaTrust) => {
                    open_or_focus_window(
                        WindowTarget::PreferencesMitmCa,
                        Some(Banner {
                            text: t!(lang, "toast.mitm_requires_ca").to_string(),
                            is_error: true,
                        }),
                        &bg_services,
                        cx,
                    );
                }
                Err(err) => {
                    open_or_focus_window(
                        WindowTarget::Alert(AlertKind::general_error(
                            key!("alert.error.toggle_mitm_title"),
                            key!("alert.error.toggle_mitm_summary"),
                            format_controller_error(lang, &err),
                        )),
                        None,
                        &bg_services,
                        cx,
                    );
                }
            }
        });
    })
    .detach();
}
