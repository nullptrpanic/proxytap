mod platform;
mod ui;

use std::cell::RefCell;
use std::env;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::{
    ActivationPolicy, AnyWindowHandle, App, AppContext, Bounds, Entity, WindowBounds,
    WindowOptions, px, size,
};
use proxytap_core::LocalProxyEngine;
use proxytap_logger::{
    LoggerEntry, error, info, init_single_file, resolve_level_from_env, resolve_log_dir,
};
use proxytap_tray::{
    ConfigStore, RealSysProxyBackend, TrayAppController, TrayController, TrayEvent,
};

use crate::platform::{read_clipboard, write_clipboard};
use crate::ui::main_window::MainWindow;
use crate::ui::{Page, SharedController};

type WindowSlot = Rc<RefCell<Option<(AnyWindowHandle, Entity<MainWindow>)>>>;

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
    let controller: SharedController = Arc::new(
        TrayAppController::new(store, engine, sysproxy, log_handle).expect("init controller"),
    );

    if let Err(err) = controller.reconcile_on_launch() {
        let entry = LoggerEntry::new().with_error(err);
        error!(entry = entry, "launch reconciliation failed");
    }

    let app_controller = Arc::clone(&controller);
    gpui_kit::application().run(move |cx: &mut App| {
        gpui_kit::init(cx);
        cx.set_activation_policy(ActivationPolicy::Accessory);

        let (tx, rx) = async_channel::unbounded::<TrayEvent>();
        let will_open_ctrl = Arc::clone(&app_controller);
        let tray = Rc::new(RefCell::new(TrayController::new(
            &app_controller.tray_snapshot(),
            tx,
            Box::new(move || {
                will_open_ctrl.refresh_helper_status();
                will_open_ctrl.tray_snapshot()
            }),
        )));

        let window_slot: WindowSlot = Rc::new(RefCell::new(None));

        let quit_ctrl = Arc::clone(&app_controller);
        cx.on_app_quit(move |_cx| {
            quit_ctrl.shutdown();
            async {}
        })
        .detach();

        let loop_ctrl = Arc::clone(&app_controller);
        let loop_tray = Rc::clone(&tray);
        let loop_slot = Rc::clone(&window_slot);

        cx.spawn(async move |cx| {
            while let Ok(event) = rx.recv().await {
                let ctrl = Arc::clone(&loop_ctrl);
                let tray_ref = Rc::clone(&loop_tray);
                let slot_ref = Rc::clone(&loop_slot);

                cx.update(|cx| {
                    handle_tray_event(event, &ctrl, &tray_ref, &slot_ref, cx);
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
    window_slot: &WindowSlot,
    cx: &mut App,
) {
    let sync_tray = |cx_ctrl: &SharedController, tray_rc: &Rc<RefCell<TrayController>>| {
        tray_rc.borrow_mut().update(&cx_ctrl.tray_snapshot());
    };

    match event {
        TrayEvent::OpenApprovalSettings => {
            controller.open_approval_settings();
        }
        TrayEvent::ToggleEnabled => {
            if let Err(err) = controller.toggle_enabled() {
                sync_tray(controller, tray);
                open_or_focus_window(
                    Page::Servers,
                    Some((err.to_string(), true)),
                    controller,
                    tray,
                    window_slot,
                    cx,
                );
            } else {
                sync_tray(controller, tray);
            }
        }
        TrayEvent::SetMode(mode) => {
            if let Err(err) = controller.set_mode(mode) {
                open_or_focus_window(
                    Page::Preferences,
                    Some((err.to_string(), true)),
                    controller,
                    tray,
                    window_slot,
                    cx,
                );
            }
            sync_tray(controller, tray);
        }
        TrayEvent::SelectServer(id) => {
            if let Err(err) = controller.select_server(&id) {
                open_or_focus_window(
                    Page::Servers,
                    Some((err.to_string(), true)),
                    controller,
                    tray,
                    window_slot,
                    cx,
                );
            }
            sync_tray(controller, tray);
        }
        TrayEvent::ImportFromClipboard => {
            let notice = match read_clipboard() {
                Some(raw) => match controller.import_ss_url(&raw) {
                    Ok(srv) => (format!("已导入服务器：{}", srv.display_label()), false),
                    Err(err) => (err.to_string(), true),
                },
                None => ("剪贴板中没有文本内容".to_string(), true),
            };
            sync_tray(controller, tray);
            open_or_focus_window(
                Page::Servers,
                Some(notice),
                controller,
                tray,
                window_slot,
                cx,
            );
        }
        TrayEvent::UpdateGfwlist => {
            let bg_ctrl = Arc::clone(controller);
            let bg_ctrl_task = Arc::clone(controller);
            let bg_tray = Rc::clone(tray);
            let bg_slot = Rc::clone(window_slot);
            cx.spawn(async move |cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { bg_ctrl_task.update_gfwlist() })
                    .await;
                cx.update(|cx| {
                    let notice = match res {
                        Ok((ts, count)) => {
                            (format!("GFWList 已更新（{ts} · {count} 条规则）"), false)
                        }
                        Err(err) => (err.to_string(), true),
                    };
                    open_or_focus_window(
                        Page::Preferences,
                        Some(notice),
                        &bg_ctrl,
                        &bg_tray,
                        &bg_slot,
                        cx,
                    );
                });
            })
            .detach();
        }
        TrayEvent::CopyShellCommand => {
            write_clipboard(&controller.shell_export_command());
        }
        TrayEvent::OpenTrafficPanel => {
            open_or_focus_window(Page::Traffic, None, controller, tray, window_slot, cx);
        }
        TrayEvent::OpenServers => {
            open_or_focus_window(Page::Servers, None, controller, tray, window_slot, cx);
        }
        TrayEvent::OpenPacRules => {
            open_or_focus_window(Page::PacRules, None, controller, tray, window_slot, cx);
        }
        TrayEvent::OpenPreferences => {
            open_or_focus_window(Page::Preferences, None, controller, tray, window_slot, cx);
        }
        TrayEvent::OpenLogs => {
            open_or_focus_window(Page::Logs, None, controller, tray, window_slot, cx);
        }
        TrayEvent::OpenAbout => {
            open_or_focus_window(Page::About, None, controller, tray, window_slot, cx);
        }
        TrayEvent::Quit => {
            cx.quit();
        }
    }
}

fn open_or_focus_window(
    page: Page,
    banner: Option<(String, bool)>,
    controller: &SharedController,
    tray: &Rc<RefCell<TrayController>>,
    window_slot: &WindowSlot,
    cx: &mut App,
) {
    // Check if an existing window handle is still alive.
    let existing = window_slot.borrow().clone();
    if let Some((handle, entity)) = existing {
        let updated = handle.update(cx, |_, window, cx| {
            entity.update(cx, |view, cx| {
                view.navigate_to(page, window, cx);
                if let Some((text, is_error)) = banner.clone() {
                    view.show_banner(text, is_error, cx);
                }
            });
            window.activate_window();
        });
        if updated.is_ok() {
            cx.activate(true);
            return;
        }
        // Window was previously closed by user; drop stale handle and recreate.
        *window_slot.borrow_mut() = None;
    }

    let bounds = Bounds::centered(None, size(px(860.), px(540.)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        ..WindowOptions::default()
    };

    let sync_ctrl = Arc::clone(controller);
    let sync_tray = Rc::clone(tray);
    let on_tray_sync: Rc<dyn Fn(&mut App)> = Rc::new(move |_cx| {
        sync_tray.borrow_mut().update(&sync_ctrl.tray_snapshot());
    });

    let ctrl_clone = Arc::clone(controller);
    match gpui_kit::open_window(options, cx, |window, cx| {
        let entity = cx.new(|cx| MainWindow::new(ctrl_clone, page, on_tray_sync, window, cx));
        if let Some((text, is_error)) = banner {
            entity.update(cx, |view, cx| view.show_banner(text, is_error, cx));
        }
        entity
    }) {
        Ok((handle, entity)) => {
            *window_slot.borrow_mut() = Some((handle, entity));
            cx.activate(true);
        }
        Err(err) => {
            let entry = LoggerEntry::new().with_error(err);
            error!(entry = entry, "failed to open main window");
        }
    }
}
