use std::sync::Arc;
use std::time::Duration;

use gpui_kit::App;
use proxytap_logger::{LoggerEntry, error};
use proxytap_transparent::TransparentStatus;
use proxytap_tray::controller::ProxyRecovery;

use crate::ui::alert_view::AlertKind;
use crate::ui::window_shell::WindowTarget;
use crate::window_manager::{
    AppServices, notify_mitm_ca_revoked, open_or_focus_window, sync_tray_and_windows,
};

/// Reconciles persisted proxy state off the main thread on launch so startup is instant.
pub fn spawn_launch_reconcile(services: AppServices, cx: &mut App) {
    let had_transparent_enabled = services.controller.config().transparent.enabled;
    cx.spawn(async move |cx| {
        let task_ctrl = Arc::clone(&services.controller);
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
            if ca_revoked {
                notify_mitm_ca_revoked(&services, cx);
            } else {
                sync_tray_and_windows(&services, cx);
            }
            let snap = services.controller.tray_snapshot();
            if let Some(detail) = snap.daemon_version_mismatch.as_deref()
                && snap.enabled
                && snap.system_proxy_enabled
            {
                open_or_focus_window(
                    WindowTarget::Alert(AlertKind::daemon_version_mismatch(snap.language, detail)),
                    None,
                    &services,
                    cx,
                );
            }
            if had_transparent_enabled {
                match &snap.transparent_status {
                    TransparentStatus::NeedsApproval => {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::ExtensionNeedsApproval),
                            None,
                            &services,
                            cx,
                        );
                    }
                    TransparentStatus::NotInApplications => {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::NotInApplications),
                            None,
                            &services,
                            cx,
                        );
                    }
                    TransparentStatus::Error(bridge_err)
                        if snap.enabled && snap.transparent_enabled =>
                    {
                        open_or_focus_window(
                            WindowTarget::Alert(AlertKind::for_transparent_bridge_error(
                                snap.language,
                                bridge_err,
                            )),
                            None,
                            &services,
                            cx,
                        );
                    }
                    _ => {}
                }
            }
        });
    })
    .detach();
}

/// Lightweight watchdog: only active while MITM is enabled; checks in-process (~1ms)
/// whether the Root CA was removed or untrusted in Keychain Access and auto-disables MITM.
pub fn spawn_mitm_ca_watchdog(services: AppServices, cx: &mut App) {
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor().timer(Duration::from_secs(5)).await;
            if !services.controller.config().mitm.enabled {
                continue;
            }
            let task_ctrl = Arc::clone(&services.controller);
            let revoked = cx
                .background_executor()
                .spawn(async move { task_ctrl.verify_mitm_ca_or_disable() })
                .await;
            if revoked {
                cx.update(|cx| {
                    notify_mitm_ca_revoked(&services, cx);
                });
            }
        }
    })
    .detach();
}

/// Recover interrupted proxy changes even while a switch is off. Idle checks
/// read local state only. Persistent failures back off to once per minute.
pub fn spawn_transparent_watchdog(services: AppServices, cx: &mut App) {
    cx.spawn(async move |cx| {
        let mut consecutive_failures: u32 = 0;
        let mut state = services.controller.proxy_recovery();
        loop {
            let delay_secs = match state {
                ProxyRecovery::Idle => 5,
                ProxyRecovery::WaitingForEngine
                | ProxyRecovery::Monitor(TransparentStatus::Starting) => 2,
                ProxyRecovery::Monitor(
                    TransparentStatus::Running
                    | TransparentStatus::NeedsApproval
                    | TransparentStatus::NotInApplications,
                ) => 15,
                ProxyRecovery::Pending
                | ProxyRecovery::Monitor(
                    TransparentStatus::Stopped
                    | TransparentStatus::NotInstalled
                    | TransparentStatus::Error(_),
                ) => [3, 6, 12, 24, 60][consecutive_failures.min(4) as usize],
            };
            cx.background_executor()
                .timer(Duration::from_secs(delay_secs))
                .await;

            let ctrl = Arc::clone(&services.controller);
            let changed = cx
                .background_executor()
                .spawn(async move { ctrl.recover_proxy_if_needed() })
                .await;
            state = services.controller.proxy_recovery();
            consecutive_failures = match state {
                ProxyRecovery::Idle
                | ProxyRecovery::WaitingForEngine
                | ProxyRecovery::Monitor(
                    TransparentStatus::Running | TransparentStatus::Starting,
                ) => 0,
                _ => consecutive_failures.saturating_add(1),
            };
            if changed {
                cx.update(|cx| {
                    sync_tray_and_windows(&services, cx);
                });
            }
        }
    })
    .detach();
}
