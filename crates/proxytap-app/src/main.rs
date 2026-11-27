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
use proxytap_transparent::RealTransparentProxyBackend;
use proxytap_tray::config::ProxyMode;
use proxytap_tray::{
    ConfigStore, RealSysProxyBackend, TrayAppController, TrayController, TrayEvent,
};

use crate::platform::{read_clipboard, show_hud_toast, write_clipboard};
use crate::ui::pac_rules_view::PacTab;
use crate::ui::prefs_view::PrefsTab;
use crate::ui::theme::sync_macos_theme;
use crate::ui::window_shell::{WindowShell, WindowTarget};
use crate::ui::{Banner, SharedController, WindowId};

// Store WeakEntity so closing a window drops WindowShell and all child views/timers immediately.
type WindowMap = Rc<RefCell<HashMap<WindowId, (AnyWindowHandle, WeakEntity<WindowShell>)>>>;

fn main() {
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

    let engine = Arc::new(LocalProxyEngine::new().expect("create proxy engine"));
    let sysproxy = Arc::new(RealSysProxyBackend::new());
    let transparent = Arc::new(RealTransparentProxyBackend::new());
    let controller: SharedController = Arc::new(
        TrayAppController::with_transparent(store, engine, sysproxy, transparent, log_handle)
            .expect("init controller"),
    );

    let app_controller = Arc::clone(&controller);
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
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
            cx.spawn(async move |cx| {
                let task_ctrl = Arc::clone(&launch_ctrl);
                let res = cx
                    .background_executor()
                    .spawn(async move { task_ctrl.reconcile_on_launch() })
                    .await;
                if let Err(err) = res {
                    let entry = LoggerEntry::new().with_error(err);
                    error!(entry = entry, "launch reconciliation failed");
                }
                cx.update(|_cx| {
                    launch_tray
                        .borrow_mut()
                        .update(&launch_ctrl.tray_snapshot());
                });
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
                    if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                        warn!("shutdown exceeded 2s deadline; proceeding with app exit");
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
            controller.open_approval_settings();
        }
        TrayEvent::ToggleEnabled => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.toggle_enabled() })
                    .await;
                cx.update(|cx| {
                    let snapshot = bg_ctrl.tray_snapshot();
                    bg_tray.borrow_mut().update(&snapshot);
                    match res {
                        Ok(()) => {
                            let label = if snapshot.enabled {
                                "ProxyTap 已开启"
                            } else {
                                "ProxyTap 已关闭"
                            };
                            show_hud_toast(label, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Servers,
                                Some(Banner {
                                    text: err.to_string(),
                                    is_error: true,
                                }),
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
        TrayEvent::SetMode(mode) => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_windows = Rc::clone(windows);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.set_mode(mode) })
                    .await;
                cx.update(|cx| {
                    bg_tray.borrow_mut().update(&bg_ctrl.tray_snapshot());
                    match res {
                        Ok(()) => {
                            let msg = match mode {
                                ProxyMode::Pac => "已切换到 PAC 自动模式",
                                ProxyMode::Global => "已切换到全局模式",
                                ProxyMode::Manual => "已切换到手动模式",
                            };
                            show_hud_toast(msg, cx);
                        }
                        Err(err) => {
                            open_or_focus_window(
                                WindowTarget::Preferences(PrefsTab::General),
                                Some(Banner {
                                    text: err.to_string(),
                                    is_error: true,
                                }),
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
                    bg_tray.borrow_mut().update(&bg_ctrl.tray_snapshot());
                    if let Err(err) = res {
                        open_or_focus_window(
                            WindowTarget::Servers,
                            Some(Banner {
                                text: err.to_string(),
                                is_error: true,
                            }),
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
        TrayEvent::ImportFromClipboard => {
            let banner = match read_clipboard() {
                Some(raw) => match controller.import_ss_url(&raw) {
                    Ok(srv) => Banner {
                        text: format!("已导入服务器：{}", srv.display_label()),
                        is_error: false,
                    },
                    Err(err) => Banner {
                        text: err.to_string(),
                        is_error: true,
                    },
                },
                None => Banner {
                    text: "剪贴板中没有文本内容".to_string(),
                    is_error: true,
                },
            };
            tray.borrow_mut().update(&controller.tray_snapshot());
            open_or_focus_window(
                WindowTarget::Servers,
                Some(banner),
                controller,
                tray,
                windows,
                cx,
            );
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
                    let banner = match res {
                        Ok((ts, count)) => Banner {
                            text: format!("GFWList 已更新（{ts} · {count} 条规则）"),
                            is_error: false,
                        },
                        Err(err) => Banner {
                            text: err.to_string(),
                            is_error: true,
                        },
                    };
                    // Refresh open PAC window in place if still alive.
                    if let Some((handle, weak_entity)) =
                        bg_windows.borrow().get(&WindowId::Pac).cloned()
                        && let Some(entity) = weak_entity.upgrade()
                    {
                        let _ = handle.update(cx, |_, window, cx| {
                            entity.update(cx, |view, cx| {
                                view.focus_target(WindowTarget::Pac(PacTab::Overview), window, cx);
                            });
                        });
                    }
                    open_or_focus_window(
                        WindowTarget::Preferences(PrefsTab::Pac),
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
        TrayEvent::CopyShellCommand => {
            write_clipboard(&controller.shell_export_command());
            show_hud_toast("已复制终端代理命令", cx);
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
                    view.focus_target(target, window, cx);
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

    let bounds = Bounds::centered(None, win_id.default_size(), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some(win_id.title().into()),
            ..TitlebarOptions::default()
        }),
        ..WindowOptions::default()
    };

    let sync_ctrl = Arc::clone(controller);
    let sync_tray = Rc::clone(tray);
    let on_tray_sync: Rc<dyn Fn(&mut App)> = Rc::new(move |_cx| {
        sync_tray.borrow_mut().update(&sync_ctrl.tray_snapshot());
    });

    let ctrl_clone = Arc::clone(controller);
    match gpui_kit::open_window(options, cx, |window, cx| {
        let entity = cx.new(|cx| WindowShell::new(ctrl_clone, target, on_tray_sync, window, cx));
        if let Some(b) = banner {
            entity.update(cx, |view, cx| view.set_banner(Some(b), cx));
        }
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
