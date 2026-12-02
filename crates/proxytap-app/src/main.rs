mod platform;
mod ui;

use std::cell::RefCell;
use std::collections::HashMap;
use std::env;
use std::io;
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use gpui_kit::{
    ActivationPolicy, AnyWindowHandle, App, AppContext, Bounds, TitlebarOptions, WeakEntity,
    WindowBounds, WindowOptions,
};
use proxytap_core::LocalProxyEngine;
use proxytap_logger::{
    LoggerEntry, error, info, init_single_file, resolve_level_from_env, resolve_log_dir, warn,
};
use proxytap_transparent::{RealTransparentProxyBackend, TransparentStatus};
use proxytap_tray::config::{AppLanguage, ProxyMode};
use proxytap_tray::{
    ConfigStore, ControllerError, MacOsLaunchctlEnvBackend, MitmToggleOutcome, RealSysProxyBackend,
    TrayAppController, TrayController, TrayEvent,
};

use crate::platform::{raise_nofile_limit, read_clipboard, show_hud_toast, write_clipboard};
use crate::ui::alert_view::AlertKind;
use crate::ui::i18n::{format_controller_error, format_transparent_detail, tr};
use crate::ui::pac_rules_view::PacTab;
use crate::ui::prefs_view::PrefsTab;
use crate::ui::theme::sync_macos_theme;
use crate::ui::window_shell::{OpenLogsCallback, WindowShell, WindowTarget};
use crate::ui::{Banner, SharedController, ToggleMitmCallback, WindowId};

// Store WeakEntity so closing a window drops WindowShell and all child views/timers immediately.
type WindowMap = Rc<RefCell<HashMap<WindowId, (AnyWindowHandle, WeakEntity<WindowShell>)>>>;

fn main() {
    let nofile_update = raise_nofile_limit();

    let store = ConfigStore::new(ConfigStore::default_app_support_dir());
    let initial_cfg = store.load().unwrap_or_default();
    let level = resolve_level_from_env();

    let log_handle = if env::var("PROXYTAP_LOG_STDOUT").ok().as_deref() == Some("1") {
        let _ = proxytap_logger::init(io::stdout(), level);
        None
    } else {
        let log_dir = resolve_log_dir(initial_cfg.log_dir.as_deref());
        match init_single_file(log_dir, initial_cfg.log_max_size_bytes(), level) {
            Ok(handle) => Some(handle),
            Err(err) => {
                let _ = proxytap_logger::init(io::stderr(), level);
                let entry = LoggerEntry::new().with_error(err);
                error!(
                    entry = entry,
                    "failed to initialize log file; fell back to stderr"
                );
                None
            }
        }
    };

    if let Some((before, after)) = nofile_update {
        let entry = LoggerEntry::new()
            .with_entry("before", before)
            .with_entry("after", after);
        info!(entry = entry, "configured process RLIMIT_NOFILE");
    }

    let engine = Arc::new(LocalProxyEngine::new().expect("create proxy engine"));
    let sysproxy = Arc::new(RealSysProxyBackend::new());
    let transparent = Arc::new(RealTransparentProxyBackend::new());
    let controller: SharedController = Arc::new(
        TrayAppController::with_transparent(
            store,
            Arc::clone(&engine),
            sysproxy,
            transparent,
            log_handle,
        )
        .expect("init controller")
        .with_launch_env(Arc::new(MacOsLaunchctlEnvBackend)),
    );
    engine.attach_mitm_runtime(controller.create_mitm_runtime());
    engine.attach_traffic_reporter(controller.traffic_reporter());

    let app_controller = Arc::clone(&controller);
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            sync_macos_theme(None, cx);
            cx.set_activation_policy(ActivationPolicy::Accessory);

            let (tx, rx) = async_channel::unbounded::<TrayEvent>();
            let will_open_ctrl = Arc::clone(&app_controller);
            // Keep menuWillOpen strictly in-memory so opening the menu can never block AppKit.
            let tray = Rc::new(RefCell::new(TrayController::new(
                &app_controller.tray_snapshot(),
                tx,
                Box::new(move || will_open_ctrl.tray_snapshot()),
            )));

            let windows: WindowMap = Rc::new(RefCell::new(HashMap::new()));

            // Reconcile proxy state off the main thread on launch so startup is always instant.
            let launch_ctrl = Arc::clone(&app_controller);
            let launch_tray = Rc::clone(&tray);
            let launch_windows = Rc::clone(&windows);
            cx.spawn(async move |cx| {
                let task_ctrl = Arc::clone(&launch_ctrl);
                let (res, ca_revoked) = cx
                    .background_executor()
                    .spawn(async move {
                        let revoked = task_ctrl.verify_mitm_ca_or_disable();
                        let res = task_ctrl.reconcile_on_launch();
                        (res, revoked)
                    })
                    .await;
                if let Err(err) = res {
                    let entry = LoggerEntry::new().with_error(err);
                    error!(entry = entry, "launch reconciliation failed");
                }
                cx.update(|cx| {
                    launch_tray
                        .borrow_mut()
                        .update(&launch_ctrl.tray_snapshot());
                    if ca_revoked {
                        notify_mitm_ca_revoked(&launch_ctrl, &launch_tray, &launch_windows, cx);
                    }
                });
            })
            .detach();

            // Lightweight watchdog: only active while MITM is enabled; checks in-process (~1ms)
            // whether the Root CA was removed or untrusted in Keychain Access and auto-disables MITM.
            let watch_ctrl = Arc::clone(&app_controller);
            let watch_tray = Rc::clone(&tray);
            let watch_windows = Rc::clone(&windows);
            cx.spawn(async move |cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(5)).await;
                    if !watch_ctrl.config().mitm.enabled {
                        continue;
                    }
                    let task_ctrl = Arc::clone(&watch_ctrl);
                    let revoked = cx
                        .background_executor()
                        .spawn(async move { task_ctrl.verify_mitm_ca_or_disable() })
                        .await;
                    if revoked {
                        cx.update(|cx| {
                            notify_mitm_ca_revoked(&watch_ctrl, &watch_tray, &watch_windows, cx);
                        });
                    }
                }
            })
            .detach();

            // Lightweight transparent proxy health & cold-boot recovery watchdog: only active while
            // both the proxy master switch and transparent proxy are enabled. Recovers from cold
            // macOS reboot races (when `nesessionmanager`/`sysextd` finish warming up after login),
            // converges `Starting -> Running` status, and self-heals after sleep/wake drops.
            let tp_watch_ctrl = Arc::clone(&app_controller);
            let tp_watch_tray = Rc::clone(&tray);
            cx.spawn(async move |cx| {
                let mut consecutive_failures: u32 = 0;
                loop {
                    let (enabled, tp_enabled, engine_ready, tp_status) =
                        tp_watch_ctrl.transparent_watchdog_state();
                    let delay_secs = if !enabled || !tp_enabled {
                        consecutive_failures = 0;
                        5
                    } else if !engine_ready {
                        // Local HTTP/PAC engine is still starting up (or rolling back);
                        // wait briefly before checking again without counting a failure.
                        consecutive_failures = 0;
                        2
                    } else {
                        match tp_status {
                            TransparentStatus::Running => {
                                consecutive_failures = 0;
                                15
                            }
                            TransparentStatus::Starting => 2,
                            TransparentStatus::NeedsApproval
                            | TransparentStatus::NotInApplications => 15,
                            TransparentStatus::Stopped
                            | TransparentStatus::NotInstalled
                            | TransparentStatus::Error(_) => match consecutive_failures {
                                0 => 3,
                                1 => 6,
                                2 => 12,
                                3 => 24,
                                _ => 60,
                            },
                        }
                    };
                    cx.background_executor()
                        .timer(Duration::from_secs(delay_secs))
                        .await;

                    let (cur_enabled, cur_tp_enabled, cur_ready, _) =
                        tp_watch_ctrl.transparent_watchdog_state();
                    if !cur_enabled || !cur_tp_enabled || !cur_ready {
                        consecutive_failures = 0;
                        continue;
                    }
                    let task_ctrl = Arc::clone(&tp_watch_ctrl);
                    let changed = cx
                        .background_executor()
                        .spawn(async move { task_ctrl.ensure_transparent_running_if_needed() })
                        .await;
                    let (after_enabled, after_tp_enabled, _, after_status) =
                        tp_watch_ctrl.transparent_watchdog_state();
                    if matches!(
                        after_status,
                        TransparentStatus::Running | TransparentStatus::Starting
                    ) {
                        consecutive_failures = 0;
                    } else if after_enabled && after_tp_enabled {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                    }
                    if changed {
                        let after = tp_watch_ctrl.tray_snapshot();
                        cx.update(|_cx| {
                            tp_watch_tray.borrow_mut().update(&after);
                        });
                    }
                }
            })
            .detach();

            // Run shutdown with a strict deadline so quitting can never hang the app.
            let quit_ctrl = Arc::clone(&app_controller);
            cx.on_app_quit(move |_cx| {
                let ctrl = Arc::clone(&quit_ctrl);
                async move {
                    let (done_tx, done_rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        ctrl.shutdown();
                        let _ = done_tx.send(());
                    });
                    if done_rx.recv_timeout(Duration::from_secs(3)).is_err() {
                        warn!("shutdown exceeded 3s deadline; proceeding with app exit");
                    }
                }
            })
            .detach();

            let loop_ctrl = Arc::clone(&app_controller);
            let loop_tray = Rc::clone(&tray);
            let loop_windows = Rc::clone(&windows);

            cx.spawn(async move |cx| {
                while let Ok(event) = rx.recv().await {
                    let ctrl = Arc::clone(&loop_ctrl);
                    let tray_ref = Rc::clone(&loop_tray);
                    let win_ref = Rc::clone(&loop_windows);

                    cx.update(|cx| {
                        handle_tray_event(event, &ctrl, &tray_ref, &win_ref, cx);
                    });
                }
            })
            .detach();

            info!("proxytap app started");
        });
}

fn handle_tray_event(
    event: TrayEvent,
    controller: &SharedController,
    tray: &Rc<RefCell<TrayController>>,
    windows: &WindowMap,
    cx: &mut App,
) {
    match event {
        TrayEvent::MenuOpened => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            cx.spawn(async move |cx| {
                let before = bg_ctrl_task.tray_snapshot();
                cx.background_executor()
                    .spawn(async move { bg_ctrl_task.refresh_helper_status() })
                    .await;
                let after = bg_ctrl.tray_snapshot();
                if before != after {
                    cx.update(|_cx| {
                        bg_tray.borrow_mut().update(&after);
                    });
                }
            })
            .detach();
        }
        TrayEvent::OpenApprovalSettings => {
            open_or_focus_window(
                WindowTarget::Alert(AlertKind::DaemonNeedsApproval),
                None,
                controller,
                tray,
                windows,
                cx,
            );
        }
        TrayEvent::ToggleEnabled => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            let (ready_tx, ready_rx) = async_channel::bounded::<()>(1);

            // Stage 1: update tray icon & show HUD toast the instant local engine flips (~5ms).
            let fast_ctrl = Arc::clone(controller);
            let fast_tray = Rc::clone(tray);
            cx.spawn(async move |cx| {
                if ready_rx.recv().await.is_ok() {
                    cx.update(|cx| {
                        let snapshot = fast_ctrl.tray_snapshot();
                        fast_tray.borrow_mut().update(&snapshot);
                        let label = if snapshot.enabled {
                            tr(snapshot.language, "ProxyTap 已开启", "ProxyTap Turned On")
                        } else {
                            tr(snapshot.language, "ProxyTap 已关闭", "ProxyTap Turned Off")
                        };
                        show_hud_toast(label, cx);
                    });
                }
            })
            .detach();

            // Stage 2: complete system proxy XPC + optional transparent proxy in background.
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        bg_ctrl_task.toggle_enabled_with_progress(move || {
                            let _ = ready_tx.try_send(());
                        })
                    })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    bg_tray.borrow_mut().update(&snapshot);
                    if let Err(err) = res {
                        let detail = format_controller_error(snapshot.language, &err);
                        if matches!(err, ControllerError::NoServerSelected) {
                            open_or_focus_window(
                                WindowTarget::Servers,
                                Some(Banner {
                                    text: detail,
                                    is_error: true,
                                }),
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        } else {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    "无法切换 ProxyTap 代理状态",
                                    "Unable to Toggle ProxyTap",
                                    "启动或停止本地代理服务时出现错误，请查看下方详情。",
                                    "An error occurred while starting or stopping the local proxy.",
                                    detail,
                                )),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::ToggleMitm => {
            trigger_toggle_mitm(controller, tray, windows, cx);
        }
        TrayEvent::SetMode(mode) => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            let (ready_tx, ready_rx) = async_channel::bounded::<()>(1);

            let fast_ctrl = Arc::clone(controller);
            let fast_tray = Rc::clone(tray);
            cx.spawn(async move |cx| {
                if ready_rx.recv().await.is_ok() {
                    cx.update(|cx| {
                        let snapshot = fast_ctrl.tray_snapshot();
                        fast_tray.borrow_mut().update(&snapshot);
                        let lang = snapshot.language;
                        let msg = match mode {
                            ProxyMode::Pac => {
                                tr(lang, "已切换到 PAC 自动模式", "Switched to PAC Auto Mode")
                            }
                            ProxyMode::Global => {
                                tr(lang, "已切换到全局模式", "Switched to Global Mode")
                            }
                            ProxyMode::Manual => {
                                tr(lang, "已切换到手动模式", "Switched to Manual Mode")
                            }
                        };
                        show_hud_toast(msg, cx);
                    });
                }
            })
            .detach();

            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        bg_ctrl_task.set_mode_with_progress(mode, move || {
                            let _ = ready_tx.try_send(());
                        })
                    })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    bg_tray.borrow_mut().update(&snapshot);
                    if let Err(err) = res {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::general_error(
                                "切换代理模式失败",
                                "Failed to Switch Proxy Mode",
                                "保存或应用代理模式时发生错误，详情如下。",
                                "An error occurred while saving or applying the proxy mode.",
                                format_controller_error(snapshot.language, &err),
                            )),
                            None,
                            &bg_ctrl,
                            &bg_tray,
                            &bg_windows,
                            cx,
                        );
                    }
                });
            })
            .detach();
        }
        TrayEvent::SelectServer(id) => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.select_server(&id) })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    bg_tray.borrow_mut().update(&snapshot);
                    match res {
                        Ok(()) => {
                            if let Some(label) = snapshot.selected_server_label.as_deref() {
                                let msg = match snapshot.language {
                                    AppLanguage::Zh => format!("已切换服务器：{label}"),
                                    AppLanguage::En => format!("Switched to {label}"),
                                };
                                show_hud_toast(&msg, cx);
                            }
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    "切换服务器失败",
                                    "Failed to Switch Server",
                                    "无法热切换 Shadowsocks 节点，详情如下。",
                                    "Unable to switch Shadowsocks server endpoint.",
                                    format_controller_error(snapshot.language, &err),
                                )),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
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
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = match raw_opt {
                    Some(raw) => Some(
                        cx.background_executor()
                            .spawn(async move { bg_ctrl_task.import_ss_url(&raw) })
                            .await,
                    ),
                    None => None,
                };
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    let lang = snapshot.language;
                    bg_tray.borrow_mut().update(&snapshot);
                    let banner = match res {
                        Some(Ok(srv)) => Banner {
                            text: match lang {
                                AppLanguage::Zh => format!("已导入服务器：{}", srv.display_label()),
                                AppLanguage::En => {
                                    format!("Imported server: {}", srv.display_label())
                                }
                            },
                            is_error: false,
                        },
                        Some(Err(err)) => Banner {
                            text: format_controller_error(lang, &err),
                            is_error: true,
                        },
                        None => Banner {
                            text: tr(
                                lang,
                                "剪贴板中没有文本内容",
                                "Clipboard does not contain text",
                            )
                            .to_string(),
                            is_error: true,
                        },
                    };
                    open_or_focus_window(
                        WindowTarget::Servers,
                        Some(banner),
                        &bg_ctrl,
                        &bg_tray,
                        &bg_windows,
                        cx,
                    );
                });
            })
            .detach();
        }
        TrayEvent::UpdateGfwlist => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.update_gfwlist() })
                    .await;
                cx.update(|cx| {
                    let lang = bg_ctrl.config().language;
                    match res {
                        Ok((ts, count)) => {
                            // Refresh open PAC window in place if still alive.
                            if let Some((handle, weak_entity)) =
                                bg_windows.borrow().get(&WindowId::Pac).cloned()
                                && let Some(entity) = weak_entity.upgrade()
                            {
                                let _ = handle.update(cx, |_, window, cx| {
                                    entity.update(cx, |view, cx| {
                                        view.refresh_pac_in_place(window, cx);
                                    });
                                });
                            }
                            let msg = match lang {
                                AppLanguage::Zh => {
                                    format!("GFWList 已更新（{ts} · {count} 条规则）")
                                }
                                AppLanguage::En => {
                                    format!("GFWList updated ({ts} · {count} rules)")
                                }
                            };
                            show_hud_toast(&msg, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::general_error(
                                    "更新 GFWList 失败",
                                    "Failed to Update GFWList",
                                    "下载或解析 GFWList 规则时发生错误，详情如下。",
                                    "An error occurred while downloading or parsing GFWList.",
                                    format_controller_error(lang, &err),
                                )),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::ToggleSystemProxy => {
            let target_enabled = !controller.tray_snapshot().system_proxy_enabled;
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            let (ready_tx, ready_rx) = async_channel::bounded::<()>(1);

            let fast_ctrl = Arc::clone(controller);
            let fast_tray = Rc::clone(tray);
            cx.spawn(async move |cx| {
                if ready_rx.recv().await.is_ok() {
                    cx.update(|cx| {
                        let snapshot = fast_ctrl.tray_snapshot();
                        fast_tray.borrow_mut().update(&snapshot);
                        let lang = snapshot.language;
                        let toast = if !target_enabled {
                            tr(lang, "系统代理已关闭", "System Proxy Turned Off")
                        } else if !snapshot.enabled {
                            tr(
                                lang,
                                "系统代理已开启（开启代理主开关后自动生效）",
                                "System Proxy armed (activates when ProxyTap turns on)",
                            )
                        } else {
                            tr(lang, "系统代理已开启", "System Proxy Turned On")
                        };
                        show_hud_toast(toast, cx);
                    });
                }
            })
            .detach();

            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        bg_ctrl_task.set_system_proxy_enabled_with_progress(
                            target_enabled,
                            move || {
                                let _ = ready_tx.try_send(());
                            },
                        )
                    })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    let lang = snapshot.language;
                    bg_tray.borrow_mut().update(&snapshot);
                    if let Err(err) = res {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::general_error(
                                "切换系统代理状态失败",
                                "Failed to Toggle System Proxy",
                                "保存或应用系统代理状态时发生错误，详情如下。",
                                "An error occurred while updating System Proxy state.",
                                format_controller_error(lang, &err),
                            )),
                            None,
                            &bg_ctrl,
                            &bg_tray,
                            &bg_windows,
                            cx,
                        );
                    }
                });
            })
            .detach();
        }
        TrayEvent::ToggleTransparentProxy => {
            let snap = controller.tray_snapshot();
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
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.set_transparent_enabled(target_enabled) })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    let lang = snapshot.language;
                    bg_tray.borrow_mut().update(&snapshot);
                    match res {
                        Ok(TransparentStatus::NeedsApproval) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::ExtensionNeedsApproval),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                        Ok(TransparentStatus::NotInApplications) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::NotInApplications),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                        Ok(TransparentStatus::Error(err_msg)) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::transparent_error(
                                    format_transparent_detail(lang, &err_msg),
                                )),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                        Ok(_) => {
                            let toast = if !target_enabled {
                                tr(lang, "透明代理已关闭", "Transparent Proxy Turned Off")
                            } else if !snapshot.enabled {
                                tr(
                                    lang,
                                    "透明代理已开启（开启代理主开关后自动生效）",
                                    "Transparent Proxy armed (activates when ProxyTap turns on)",
                                )
                            } else {
                                tr(lang, "透明代理已开启", "Transparent Proxy Turned On")
                            };
                            show_hud_toast(toast, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Alert(AlertKind::transparent_error(
                                    format_controller_error(lang, &err),
                                )),
                                None,
                                &bg_ctrl,
                                &bg_tray,
                                &bg_windows,
                                cx,
                            );
                        }
                    }
                });
            })
            .detach();
        }
        TrayEvent::CopyShellCommand => {
            let lang = controller.config().language;
            write_clipboard(&controller.shell_export_command());
            show_hud_toast(
                tr(lang, "已复制终端代理命令", "Copied terminal proxy command"),
                cx,
            );
        }
        TrayEvent::OpenTrafficPanel => {
            open_or_focus_window(WindowTarget::Traffic, None, controller, tray, windows, cx);
        }
        TrayEvent::OpenServers => {
            open_or_focus_window(WindowTarget::Servers, None, controller, tray, windows, cx);
        }
        TrayEvent::OpenPacOverview => {
            open_or_focus_window(
                WindowTarget::Pac(PacTab::Overview),
                None,
                controller,
                tray,
                windows,
                cx,
            );
        }
        TrayEvent::OpenPacRules => {
            open_or_focus_window(
                WindowTarget::Pac(PacTab::UserRules),
                None,
                controller,
                tray,
                windows,
                cx,
            );
        }
        TrayEvent::OpenPreferences => {
            open_or_focus_window(
                WindowTarget::Preferences(PrefsTab::General),
                None,
                controller,
                tray,
                windows,
                cx,
            );
        }
        TrayEvent::OpenLogs => {
            open_or_focus_window(WindowTarget::Logs, None, controller, tray, windows, cx);
        }
        TrayEvent::OpenAbout => {
            open_or_focus_window(WindowTarget::About, None, controller, tray, windows, cx);
        }
        TrayEvent::Quit => {
            cx.quit();
        }
    }
}

fn open_or_focus_window(
    target: WindowTarget,
    banner: Option<Banner>,
    controller: &SharedController,
    tray: &Rc<RefCell<TrayController>>,
    windows: &WindowMap,
    cx: &mut App,
) {
    let win_id = target.window_id();
    let existing = windows.borrow().get(&win_id).cloned();
    if let Some((handle, weak_entity)) = existing {
        if let Some(entity) = weak_entity.upgrade() {
            let updated = handle.update(cx, |_, window, cx| {
                entity.update(cx, |view, cx| {
                    view.focus_target(target.clone(), window, cx);
                    view.set_banner(banner.clone(), cx);
                });
                window.activate_window();
            });
            if updated.is_ok() {
                cx.activate(true);
                return;
            }
        }
        windows.borrow_mut().remove(&win_id);
    }

    let lang = controller.config().language;
    let initial_title = match &target {
        WindowTarget::Alert(kind) => kind.window_title(lang),
        _ => win_id.title(lang),
    };
    let bounds = Bounds::centered(None, win_id.default_size(), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some(initial_title.into()),
            ..TitlebarOptions::default()
        }),
        // Keep hidden until GPUI finishes `a11y_init` so `accesskit_macos` subclasses
        // `contentView` before `makeKeyAndOrderFront:` triggers Touch Bar KVO observation.
        show: false,
        focus: false,
        ..WindowOptions::default()
    };

    let sync_ctrl = Arc::clone(controller);
    let sync_tray = Rc::clone(tray);
    let sync_windows = Rc::clone(windows);
    let on_tray_sync: Rc<dyn Fn(&mut App)> = Rc::new(move |cx| {
        sync_tray.borrow_mut().update(&sync_ctrl.tray_snapshot());
        let windows_for_defer = Rc::clone(&sync_windows);
        cx.defer(move |cx| {
            sync_all_open_windows(&windows_for_defer, cx);
        });
    });

    let logs_ctrl = Arc::clone(controller);
    let logs_tray = Rc::clone(tray);
    let logs_windows = Rc::clone(windows);
    let on_open_logs: OpenLogsCallback = Rc::new(move |cx| {
        open_or_focus_window(
            WindowTarget::Logs,
            None,
            &logs_ctrl,
            &logs_tray,
            &logs_windows,
            cx,
        );
    });

    let mitm_ctrl = Arc::clone(controller);
    let mitm_tray = Rc::clone(tray);
    let mitm_windows = Rc::clone(windows);
    let on_toggle_mitm: ToggleMitmCallback = Rc::new(move |cx| {
        trigger_toggle_mitm(&mitm_ctrl, &mitm_tray, &mitm_windows, cx);
    });

    let ctrl_clone = Arc::clone(controller);
    match gpui_kit::open_window(options, cx, |window, cx| {
        let entity = cx.new(|cx| {
            WindowShell::new(
                ctrl_clone,
                target,
                on_tray_sync,
                on_open_logs,
                on_toggle_mitm,
                window,
                cx,
            )
        });
        if let Some(b) = banner {
            entity.update(cx, |view, cx| view.set_banner(Some(b), cx));
        }
        window.activate_window();
        entity
    }) {
        Ok((handle, entity)) => {
            windows
                .borrow_mut()
                .insert(win_id, (handle, entity.downgrade()));
            cx.activate(true);
        }
        Err(err) => {
            let entry = LoggerEntry::new().with_error(err);
            error!(entry = entry, "failed to open window");
        }
    }
}

fn trigger_toggle_mitm(
    controller: &SharedController,
    tray: &Rc<RefCell<TrayController>>,
    windows: &WindowMap,
    cx: &mut App,
) {
    let bg_ctrl = Arc::clone(controller);
    let bg_ctrl_task = Arc::clone(controller);
    let bg_tray = Rc::clone(tray);
    let bg_windows = Rc::clone(windows);
    cx.spawn(async move |cx| {
        let res = cx
            .background_executor()
            .spawn(async move { bg_ctrl_task.toggle_mitm() })
            .await;
        cx.update(|cx| {
            let snapshot = bg_ctrl.tray_snapshot();
            let lang = snapshot.language;
            bg_tray.borrow_mut().update(&snapshot);
            let windows_for_defer = Rc::clone(&bg_windows);
            cx.defer(move |cx| {
                sync_all_open_windows(&windows_for_defer, cx);
            });
            match res {
                Ok(MitmToggleOutcome::Enabled) => {
                    show_hud_toast(
                        tr(lang, "已开启中间人解密", "MITM Decryption Turned On"),
                        cx,
                    );
                }
                Ok(MitmToggleOutcome::Disabled) => {
                    show_hud_toast(
                        tr(lang, "已关闭中间人解密", "MITM Decryption Turned Off"),
                        cx,
                    );
                }
                Ok(MitmToggleOutcome::RequiresCaTrust) => {
                    open_or_focus_window(
                        WindowTarget::PreferencesMitmCa,
                        Some(Banner {
                            text: tr(
                                lang,
                                "请先安装并信任 ProxyTap 根证书，然后才能开启中间人解密。",
                                "Please install and trust the ProxyTap Root CA first before enabling MITM decryption.",
                            )
                            .to_string(),
                            is_error: true,
                        }),
                        &bg_ctrl,
                        &bg_tray,
                        &bg_windows,
                        cx,
                    );
                }
                Err(err) => {
                    open_or_focus_window(
                        WindowTarget::Alert(AlertKind::general_error(
                            "切换中间人解密失败",
                            "Failed to Toggle MITM Decryption",
                            "保存或应用中间人解密开关时发生错误，详情如下。",
                            "An error occurred while updating MITM decryption state.",
                            format_controller_error(lang, &err),
                        )),
                        None,
                        &bg_ctrl,
                        &bg_tray,
                        &bg_windows,
                        cx,
                    );
                }
            }
        });
    })
    .detach();
}

fn notify_mitm_ca_revoked(
    controller: &SharedController,
    tray: &Rc<RefCell<TrayController>>,
    windows: &WindowMap,
    cx: &mut App,
) {
    let snapshot = controller.tray_snapshot();
    let lang = snapshot.language;
    tray.borrow_mut().update(&snapshot);
    show_hud_toast(
        tr(
            lang,
            "根证书已失效，中间人解密已自动关闭",
            "Root CA removed — MITM turned off",
        ),
        cx,
    );
    open_or_focus_window(
        WindowTarget::PreferencesMitmCa,
        Some(Banner {
            text: tr(
                lang,
                "检测到 ProxyTap 根证书已被删除或取消信任，中间人解密开关已自动关闭，请重新安装并信任根证书。",
                "ProxyTap Root CA was removed or untrusted. MITM decryption has been automatically turned off — please reinstall and trust the Root CA.",
            )
            .to_string(),
            is_error: true,
        }),
        controller,
        tray,
        windows,
        cx,
    );
}

fn sync_all_open_windows(windows: &WindowMap, cx: &mut App) {
    let entries: Vec<(AnyWindowHandle, WeakEntity<WindowShell>)> =
        windows.borrow().values().cloned().collect();
    for (handle, weak_entity) in entries {
        if let Some(entity) = weak_entity.upgrade() {
            let _ = handle.update(cx, |_, window, cx| {
                entity.update(cx, |view, cx| {
                    view.sync_language(window, cx);
                });
            });
        }
    }
}
