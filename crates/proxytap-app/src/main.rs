mod platform;
mod tray_actions;
mod ui;
mod watchdogs;
mod window_manager;

use std::cell::RefCell;
use std::env;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::{ActivationPolicy, App};
use proxytap_core::LocalProxyEngine;
use proxytap_logger::{
    LoggerEntry, error, info, init_single_file, resolve_level_from_env, resolve_log_dir, warn,
};
use proxytap_transparent::RealTransparentProxyBackend;
use proxytap_tray::{
    ConfigStore, MacOsLaunchctlEnvBackend, RealSysProxyBackend, TrayAppController, TrayController,
    TrayEvent,
};

use crate::platform::raise_nofile_limit;
use crate::tray_actions::handle_tray_event;
use crate::ui::SharedController;
use crate::ui::theme::sync_macos_theme;
use crate::watchdogs::{
    spawn_launch_reconcile, spawn_mitm_ca_watchdog, spawn_transparent_watchdog,
};
use crate::window_manager::AppServices;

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

    let initial_lang = initial_cfg.language;
    let app_controller = Arc::clone(&controller);
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            crate::ui::tooltip::bind_keys(cx);
            crate::ui::tooltip::set_active_ui_language(initial_lang, cx);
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
            let services = AppServices::new(Arc::clone(&app_controller), tray);

            spawn_launch_reconcile(services.clone(), cx);
            spawn_mitm_ca_watchdog(services.clone(), cx);
            spawn_transparent_watchdog(services.clone(), cx);

            // Run shutdown off the main thread with an async deadline WITHOUT blocking the GPUI
            // main thread, so AppKit/NE completion handlers dispatched onto `dispatch_get_main_queue()`
            // (such as `NETransparentProxyManager.loadAllFromPreferences`) complete cleanly.
            let quit_ctrl = Arc::clone(&app_controller);
            cx.on_app_quit(move |cx| {
                let ctrl = Arc::clone(&quit_ctrl);
                let bg = cx.background_executor().clone();
                async move {
                    let (race_tx, race_rx) = async_channel::bounded::<bool>(2);
                    let done_tx = race_tx.clone();
                    std::thread::spawn(move || {
                        ctrl.shutdown();
                        let _ = done_tx.try_send(true);
                    });
                    let timer_bg = bg.clone();
                    bg.spawn(async move {
                        timer_bg.timer(Duration::from_secs(4)).await;
                        let _ = race_tx.try_send(false);
                    })
                    .detach();
                    if race_rx.recv().await != Ok(true) {
                        warn!("shutdown exceeded 4s deadline; proceeding with app exit");
                    }
                }
            })
            .detach();

            cx.spawn(async move |cx| {
                while let Ok(event) = rx.recv().await {
                    let loop_services = services.clone();
                    cx.update(|cx| {
                        handle_tray_event(event, &loop_services, cx);
                    });
                }
            })
            .detach();

            info!("proxytap app started");
        });
}
