use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::{
    AnyWindowHandle, App, AppContext, Bounds, TitlebarOptions, WeakEntity, WindowBounds,
    WindowOptions,
};
use proxytap_i18n::t;
use proxytap_logger::{LoggerEntry, error};
use proxytap_tray::TrayController;

use crate::platform::{activate_app_deferred, show_hud_toast};
use crate::tray_actions::trigger_toggle_mitm;
use crate::ui::window_shell::{OpenLogsCallback, WindowShell, WindowTarget};
use crate::ui::{Banner, SharedController, ToggleMitmCallback, WindowId};

// Store WeakEntity so closing a window drops WindowShell and all child views/timers immediately.
pub type WindowMap = Rc<RefCell<HashMap<WindowId, (AnyWindowHandle, WeakEntity<WindowShell>)>>>;

/// Shared main-thread service handles passed between tray actions, watchdogs, and window callbacks.
#[derive(Clone)]
pub struct AppServices {
    pub controller: SharedController,
    pub tray: Rc<RefCell<TrayController>>,
    pub windows: WindowMap,
}

impl AppServices {
    pub fn new(controller: SharedController, tray: Rc<RefCell<TrayController>>) -> Self {
        Self {
            controller,
            tray,
            windows: Rc::new(RefCell::new(HashMap::new())),
        }
    }
}

pub fn open_or_focus_window(
    target: WindowTarget,
    banner: Option<Banner>,
    services: &AppServices,
    cx: &mut App,
) {
    let win_id = target.window_id();
    let existing = services.windows.borrow().get(&win_id).cloned();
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
                activate_app_deferred(cx);
                return;
            }
        }
        services.windows.borrow_mut().remove(&win_id);
    }

    let lang = services.controller.config().language;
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

    let sync_services = services.clone();
    let on_tray_sync: Rc<dyn Fn(&mut App)> = Rc::new(move |cx| {
        sync_tray_and_windows(&sync_services, cx);
    });

    let logs_services = services.clone();
    let on_open_logs: OpenLogsCallback = Rc::new(move |cx| {
        open_or_focus_window(WindowTarget::Logs, None, &logs_services, cx);
    });

    let mitm_services = services.clone();
    let on_toggle_mitm: ToggleMitmCallback = Rc::new(move |cx| {
        trigger_toggle_mitm(&mitm_services, cx);
    });

    let ctrl_clone = Arc::clone(&services.controller);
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
            services
                .windows
                .borrow_mut()
                .insert(win_id, (handle, entity.downgrade()));
            activate_app_deferred(cx);
        }
        Err(err) => {
            let entry = LoggerEntry::new().with_error(err);
            error!(entry = entry, "failed to open window");
        }
    }
}

/// Updates the tray menu snapshot immediately and schedules a deferred state + language
/// refresh across all currently open windows without discarding unsaved user drafts.
pub fn sync_tray_and_windows(services: &AppServices, cx: &mut App) {
    let snapshot = services.controller.tray_snapshot();
    services.tray.borrow_mut().update(&snapshot);
    let windows = Rc::clone(&services.windows);
    cx.defer(move |cx| {
        sync_all_open_windows(&windows, cx);
    });
}

pub fn sync_all_open_windows(windows: &WindowMap, cx: &mut App) {
    let entries: Vec<(AnyWindowHandle, WeakEntity<WindowShell>)> =
        windows.borrow().values().cloned().collect();
    for (handle, weak_entity) in entries {
        if let Some(entity) = weak_entity.upgrade() {
            let _ = handle.update(cx, |_, window, cx| {
                entity.update(cx, |view, cx| {
                    view.sync_from_controller(window, cx);
                });
            });
        }
    }
}

pub fn refresh_pac_window_in_place(windows: &WindowMap, cx: &mut App) {
    if let Some((handle, weak_entity)) = windows.borrow().get(&WindowId::Pac).cloned()
        && let Some(entity) = weak_entity.upgrade()
    {
        let _ = handle.update(cx, |_, window, cx| {
            entity.update(cx, |view, cx| {
                view.refresh_pac_in_place(window, cx);
            });
        });
    }
}

pub fn notify_mitm_ca_revoked(services: &AppServices, cx: &mut App) {
    let snapshot = services.controller.tray_snapshot();
    let lang = snapshot.language;
    sync_tray_and_windows(services, cx);
    show_hud_toast(t!(lang, "toast.mitm_ca_revoked_short"), cx);
    open_or_focus_window(
        WindowTarget::PreferencesMitmCa,
        Some(Banner {
            text: t!(lang, "toast.mitm_ca_revoked_banner").to_string(),
            is_error: true,
        }),
        services,
        cx,
    );
}
