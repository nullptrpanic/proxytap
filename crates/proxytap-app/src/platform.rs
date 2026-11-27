use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gpui_kit::App;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{MainThreadMarker, msg_send};
use objc2_app_kit::{
    NSBackingStoreType, NSColor, NSFloatingWindowLevel, NSFont, NSFontWeightMedium, NSImage,
    NSImageSymbolConfiguration, NSImageView, NSPanel, NSPasteboard, NSPasteboardTypeString,
    NSScreen, NSTextAlignment, NSTextField, NSVisualEffectBlendingMode, NSVisualEffectMaterial,
    NSVisualEffectState, NSVisualEffectView, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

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
pub fn show_hud_toast(title: &str, cx: &mut App) {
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

    let label = NSTextField::labelWithString(&NSString::from_str(title), mtm);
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
    let content_rect = NSRect::new(NSPoint::new(origin_x, origin_y), NSSize::new(hud_w, hud_h));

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
        let cfg = NSImageSymbolConfiguration::configurationWithPointSize_weight(28.0, unsafe {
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

    // Smoothly fade out and release the panel without leaking timers.
    cx.spawn(async move |cx| {
        cx.background_executor()
            .timer(Duration::from_millis(1350))
            .await;
        for step in [0.75_f64, 0.45, 0.2, 0.0] {
            let still_active = cx.update(|_| {
                ACTIVE_HUD.with(|slot| {
                    if let Some(hud) = slot.borrow().as_ref()
                        && hud.generation == generation
                    {
                        hud.panel.setAlphaValue(step);
                        return true;
                    }
                    false
                })
            });
            if !still_active {
                return;
            }
            cx.background_executor()
                .timer(Duration::from_millis(45))
                .await;
        }
        cx.update(|_| {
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

const MAX_IN_MEMORY_LOG_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub struct LogTailer {
    path: Option<PathBuf>,
    offset: u64,
    content: String,
}

impl LogTailer {
    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn reset(&mut self) {
        self.path = None;
        self.offset = 0;
        self.content.clear();
    }

    /// Incrementally reads only newly appended bytes from `path`.
    /// Resets cleanly when `path` changes or the file was truncated (`len < offset`).
    pub fn poll(&mut self, path: &Path) -> bool {
        let mut changed = false;
        if self.path.as_deref() != Some(path) {
            self.path = Some(path.to_path_buf());
            self.offset = 0;
            self.content.clear();
            changed = true;
        }

        let Ok(meta) = fs::metadata(path) else {
            if !self.content.is_empty() || self.offset > 0 {
                self.offset = 0;
                self.content.clear();
                return true;
            }
            return changed;
        };

        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
            self.content.clear();
            changed = true;
        }

        if len == self.offset {
            return changed;
        }

        let Ok(mut file) = File::open(path) else {
            return changed;
        };
        let start = if self.offset == 0 && len > MAX_IN_MEMORY_LOG_BYTES as u64 {
            len - MAX_IN_MEMORY_LOG_BYTES as u64
        } else {
            self.offset
        };
        if file.seek(SeekFrom::Start(start)).is_err() {
            return changed;
        }

        let mut delta = Vec::new();
        if file.read_to_end(&mut delta).is_err() {
            return changed;
        }

        self.offset = start.saturating_add(delta.len() as u64);
        if !delta.is_empty() {
            self.content.push_str(&String::from_utf8_lossy(&delta));
            if self.content.len() > MAX_IN_MEMORY_LOG_BYTES {
                let mut trim_at = self.content.len() - MAX_IN_MEMORY_LOG_BYTES;
                while trim_at < self.content.len() && !self.content.is_char_boundary(trim_at) {
                    trim_at += 1;
                }
                if let Some(nl) = self.content[trim_at..].find('\n') {
                    trim_at += nl + 1;
                }
                self.content.drain(..trim_at);
            }
            return true;
        }

        changed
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

    #[test]
    fn log_tailer_reads_incrementally_handles_truncation_path_switch_and_lossy_utf8() {
        let dir = std::env::temp_dir().join(format!("proxytap-tailer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("a.log");
        let f2 = dir.join("b.log");

        std::fs::write(&f1, b"first\n").unwrap();
        let mut tailer = LogTailer::default();
        assert!(tailer.poll(&f1));
        assert_eq!(tailer.content(), "first\n");

        assert!(!tailer.poll(&f1));

        use std::io::Write;
        let mut fh = std::fs::OpenOptions::new().append(true).open(&f1).unwrap();
        fh.write_all(b"sec\xffond\n").unwrap();
        drop(fh);
        assert!(tailer.poll(&f1));
        assert!(tailer.content().starts_with("first\nsec"));
        assert!(tailer.content().ends_with("ond\n"));

        std::fs::write(&f1, b"new\n").unwrap();
        assert!(tailer.poll(&f1));
        assert_eq!(tailer.content(), "new\n");

        std::fs::write(&f2, b"alt\n").unwrap();
        assert!(tailer.poll(&f2));
        assert_eq!(tailer.content(), "alt\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
