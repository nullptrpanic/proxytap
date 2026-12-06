use std::cell::RefCell;
use std::time::Duration;

use gpui_kit::{App, Window};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{MainThreadMarker, msg_send};
use objc2_app_kit::{
    NSApplication, NSBackingStoreType, NSColor, NSFloatingWindowLevel, NSFont, NSFontWeightMedium,
    NSImage, NSImageSymbolConfiguration, NSImageView, NSPanel, NSPasteboard,
    NSPasteboardTypeString, NSScreen, NSTextAlignment, NSTextField, NSVisualEffectBlendingMode,
    NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView, NSWindowCollectionBehavior,
    NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

/// Raises the soft `RLIMIT_NOFILE` limit above macOS `launchd`'s 256-FD GUI default so the local
/// Shadowsocks HTTP proxy and PAC server never hit `EMFILE (os error 24)` under normal browser load.
/// Returns `Some((before, after))` when `getrlimit` succeeds.
#[cfg(target_os = "macos")]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    const TARGET_NOFILE: u64 = 65_536;

    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return None;
    }
    let before = rl.rlim_cur;
    if before >= TARGET_NOFILE {
        return Some((before, before));
    }

    let mut max_per_proc: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let sysctl_ok = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut max_per_proc as *mut libc::c_int).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    let kernel_cap = if sysctl_ok && max_per_proc > 0 {
        max_per_proc as u64
    } else {
        10_240
    };

    let hard_cap = if rl.rlim_max == libc::RLIM_INFINITY {
        kernel_cap
    } else {
        rl.rlim_max.min(kernel_cap)
    };

    // Try descending limits because macOS x86_64 non-POSIX `setrlimit` may cap at OPEN_MAX (10240).
    let candidates = [TARGET_NOFILE.min(hard_cap), 16_384, 10_240, 4_096];
    for candidate in candidates {
        let desired = candidate.min(hard_cap);
        if desired <= before {
            continue;
        }
        let next = libc::rlimit {
            rlim_cur: desired,
            rlim_max: rl.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
            return Some((before, desired));
        }
    }

    Some((before, before))
}

#[cfg(not(target_os = "macos"))]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "macos")]
fn ns_window_ptr(window: &Window) -> Option<*mut AnyObject> {
    let rwh = raw_window_handle::HasWindowHandle::window_handle(window).ok()?;
    let raw_window_handle::RawWindowHandle::AppKit(appkit) = rwh.as_raw() else {
        return None;
    };
    let ns_view: *mut AnyObject = appkit.ns_view.as_ptr().cast();
    if ns_view.is_null() {
        return None;
    }
    let ns_window: *mut AnyObject = unsafe { msg_send![ns_view, window] };
    (!ns_window.is_null()).then_some(ns_window)
}

/// Activates ProxyTap on the next foreground executor turn, outside GPUI's `App` `RefCell`
/// borrow, so AppKit cannot re-enter `displayLayer:` / frame rendering while `AsyncApp::update`
/// is still holding a mutable `App` borrow.
#[cfg(target_os = "macos")]
pub fn activate_app_deferred(cx: &App) {
    cx.foreground_executor()
        .spawn(async move {
            if let Some(mtm) = MainThreadMarker::new() {
                let app = NSApplication::sharedApplication(mtm);
                #[allow(deprecated)]
                app.activateIgnoringOtherApps(true);
            }
        })
        .detach();
}

#[cfg(not(target_os = "macos"))]
pub fn activate_app_deferred(_cx: &App) {}

/// Returns the opaque `NSWindow` pointer address without mutating AppKit state.
/// Safe to call while GPUI's `App` borrow is active; callers should perform `orderOut:` /
/// `close` after releasing `cx.update(...)`.
#[cfg(target_os = "macos")]
pub fn ns_window_addr(window: &Window) -> Option<usize> {
    ns_window_ptr(window).map(|ptr| ptr as usize)
}

#[cfg(not(target_os = "macos"))]
pub fn ns_window_addr(_window: &Window) -> Option<usize> {
    None
}

/// Hides a visible AppKit `NSWindow` via `orderOut:` outside GPUI's `App` borrow.
/// Returns `true` if the window was visible and ordered out.
#[cfg(target_os = "macos")]
pub fn order_out_ns_window_addr(ns_window_addr: usize) -> bool {
    let ns_window = ns_window_addr as *mut AnyObject;
    if ns_window.is_null() {
        return false;
    }
    unsafe {
        let is_visible: bool = msg_send![ns_window, isVisible];
        if !is_visible {
            return false;
        }
        let _: () = msg_send![ns_window, orderOut: std::ptr::null_mut::<AnyObject>()];
    }
    true
}

#[cfg(not(target_os = "macos"))]
pub fn order_out_ns_window_addr(_ns_window_addr: usize) -> bool {
    false
}

/// Closes a previously hidden `NSWindow` pointer if it is still not visible (skipping if the
/// user re-opened and showed the window during the deferred teardown delay).
#[cfg(target_os = "macos")]
pub fn close_hidden_ns_window(ns_window_addr: usize) {
    let ns_window = ns_window_addr as *mut AnyObject;
    if ns_window.is_null() {
        return;
    }
    unsafe {
        let is_visible: bool = msg_send![ns_window, isVisible];
        if !is_visible {
            let _: () = msg_send![ns_window, close];
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn close_hidden_ns_window(_ns_window_addr: usize) {}

pub fn read_clipboard() -> Option<String> {
    let pb = NSPasteboard::generalPasteboard();
    let s = pb.stringForType(unsafe { NSPasteboardTypeString })?;
    Some(s.to_string())
}

pub fn write_clipboard(text: &str) {
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    let ns_text = NSString::from_str(text);
    pb.setString_forType(&ns_text, unsafe { NSPasteboardTypeString });
}

pub fn current_app_bundle_path() -> String {
    let bundle = objc2_foundation::NSBundle::mainBundle();
    bundle.bundlePath().to_string()
}

pub fn open_applications_folder() {
    let _ = std::process::Command::new("open")
        .arg("/Applications")
        .spawn();
}

struct ActiveHud {
    generation: u64,
    panel: Retained<NSPanel>,
}

thread_local! {
    static ACTIVE_HUD: RefCell<Option<ActiveHud>> = const { RefCell::new(None) };
    static HUD_GEN: RefCell<u64> = const { RefCell::new(0) };
}

/// Shows a ShadowsocksX-NG style centered translucent macOS HUD toast that does not
/// steal focus or require notification permissions, and auto-dismisses after ~1.5s.
/// Runs all AppKit `NSPanel` mutations on the foreground executor outside GPUI's `App` borrow
/// so ordering or closing the HUD can never trigger a re-entrant `RefCell` borrow error.
pub fn show_hud_toast(title: &str, cx: &mut App) {
    let title = title.to_string();
    let bg = cx.background_executor().clone();
    cx.foreground_executor()
        .spawn(async move {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };

            let generation = HUD_GEN.with(|g| {
                let mut val = g.borrow_mut();
                *val = val.wrapping_add(1);
                *val
            });

            // Close any previous HUD cleanly before displaying the new one.
            ACTIVE_HUD.with(|slot| {
                if let Some(prev) = slot.borrow_mut().take() {
                    prev.panel.orderOut(None);
                    prev.panel.close();
                }
            });

            let label = NSTextField::labelWithString(&NSString::from_str(&title), mtm);
            let font = NSFont::systemFontOfSize_weight(14.0, unsafe { NSFontWeightMedium });
            label.setFont(Some(&font));
            label.setTextColor(Some(&NSColor::labelColor()));
            label.setAlignment(NSTextAlignment::Center);
            label.sizeToFit();
            let text_size = label.frame().size;

            let hud_w = (text_size.width + 56.0).clamp(186.0, 360.0);
            let hud_h = 98.0;

            let screen_frame = NSScreen::mainScreen(mtm)
                .map(|s| s.visibleFrame())
                .unwrap_or_else(|| NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1440.0, 900.0)));
            let origin_x = screen_frame.origin.x + (screen_frame.size.width - hud_w) * 0.5;
            let origin_y = screen_frame.origin.y + (screen_frame.size.height - hud_h) * 0.5 + 36.0;
            let content_rect =
                NSRect::new(NSPoint::new(origin_x, origin_y), NSSize::new(hud_w, hud_h));

            let style = NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel;
            let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
                mtm.alloc::<NSPanel>(),
                content_rect,
                style,
                NSBackingStoreType::Buffered,
                false,
            );
            panel.setOpaque(false);
            panel.setBackgroundColor(Some(&NSColor::clearColor()));
            panel.setHasShadow(true);
            panel.setLevel(NSFloatingWindowLevel);
            panel.setIgnoresMouseEvents(true);
            panel.setHidesOnDeactivate(false);
            panel.setCollectionBehavior(
                NSWindowCollectionBehavior::CanJoinAllSpaces
                    | NSWindowCollectionBehavior::Stationary
                    | NSWindowCollectionBehavior::IgnoresCycle,
            );
            // Retained<NSPanel> owns the window lifecycle; disable AppKit release-on-close.
            unsafe { panel.setReleasedWhenClosed(false) };

            let local_bounds = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(hud_w, hud_h));
            let effect_view =
                NSVisualEffectView::initWithFrame(mtm.alloc::<NSVisualEffectView>(), local_bounds);
            effect_view.setMaterial(NSVisualEffectMaterial::HUDWindow);
            effect_view.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
            effect_view.setState(NSVisualEffectState::Active);
            effect_view.setWantsLayer(true);
            if let Some(layer) = effect_view.layer() {
                unsafe {
                    let layer_obj: &AnyObject = layer.as_ref();
                    let _: () = msg_send![layer_obj, setCornerRadius: 16.0f64];
                    let _: () = msg_send![layer_obj, setMasksToBounds: true];
                }
            }

            // Green checkmark SF Symbol centered above the label.
            let sym_name = NSString::from_str("checkmark.circle.fill");
            if let Some(base_img) =
                NSImage::imageWithSystemSymbolName_accessibilityDescription(&sym_name, None)
            {
                let cfg =
                    NSImageSymbolConfiguration::configurationWithPointSize_weight(28.0, unsafe {
                        NSFontWeightMedium
                    });
                let img = base_img
                    .imageWithSymbolConfiguration(&cfg)
                    .unwrap_or(base_img);
                let img_view = NSImageView::imageViewWithImage(&img, mtm);
                img_view.setContentTintColor(Some(&NSColor::systemGreenColor()));
                let icon_size = 34.0;
                img_view.setFrame(NSRect::new(
                    NSPoint::new((hud_w - icon_size) * 0.5, hud_h - 16.0 - icon_size),
                    NSSize::new(icon_size, icon_size),
                ));
                effect_view.addSubview(&img_view);
            }

            let label_h = text_size.height.max(20.0);
            label.setFrame(NSRect::new(
                NSPoint::new(16.0, 18.0),
                NSSize::new(hud_w - 32.0, label_h),
            ));
            effect_view.addSubview(&label);

            panel.setContentView(Some(&effect_view));
            panel.setAlphaValue(0.98);
            panel.orderFrontRegardless();

            ACTIVE_HUD.with(|slot| {
                *slot.borrow_mut() = Some(ActiveHud { generation, panel });
            });

            // Smoothly fade out and release the panel without borrowing `App`.
            bg.timer(Duration::from_millis(1350)).await;
            for step in [0.75_f64, 0.45, 0.2, 0.0] {
                let still_active = ACTIVE_HUD.with(|slot| {
                    if let Some(hud) = slot.borrow().as_ref()
                        && hud.generation == generation
                    {
                        hud.panel.setAlphaValue(step);
                        return true;
                    }
                    false
                });
                if !still_active {
                    return;
                }
                bg.timer(Duration::from_millis(45)).await;
            }
            ACTIVE_HUD.with(|slot| {
                if slot
                    .borrow()
                    .as_ref()
                    .is_some_and(|h| h.generation == generation)
                    && let Some(hud) = slot.borrow_mut().take()
                {
                    hud.panel.orderOut(None);
                    hud.panel.close();
                }
            });
        })
        .detach();
}

pub fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_byte_size_formats_human_units() {
        assert_eq!(format_byte_size(0), "0 B");
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(2048), "2.0 KB");
        assert_eq!(format_byte_size(3 * 1024 * 1024 + 200_000), "3.2 MB");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn raise_nofile_limit_keeps_or_raises_soft_limit_above_launchd_default() {
        let (before, after) = raise_nofile_limit().expect("getrlimit(RLIMIT_NOFILE) succeeds");
        assert!(after >= before);
        assert!(
            after >= 4_096,
            "expected raised RLIMIT_NOFILE >= 4096, got {after}"
        );
    }
}
