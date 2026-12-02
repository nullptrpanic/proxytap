use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "macos")]
#[repr(C)]
struct Rlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[cfg(target_os = "macos")]
const RLIMIT_NOFILE: c_int = 8;
#[cfg(target_os = "macos")]
const RLIM_INFINITY: u64 = 0x7fff_ffff_ffff_ffff;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn getrlimit(resource: c_int, rlp: *mut Rlimit) -> c_int;
    fn setrlimit(resource: c_int, rlp: *const Rlimit) -> c_int;
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
}

/// Raises the soft `RLIMIT_NOFILE` limit above macOS `launchd`'s 256-FD GUI default so the local
/// Shadowsocks HTTP proxy and PAC server never hit `EMFILE (os error 24)` under normal browser load.
/// Returns `Some((before, after))` when `getrlimit` succeeds.
#[cfg(target_os = "macos")]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    const TARGET_NOFILE: u64 = 65_536;

    let mut rl = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) } != 0 {
        return None;
    }
    let before = rl.rlim_cur;
    if before >= TARGET_NOFILE {
        return Some((before, before));
    }

    let mut max_per_proc: c_int = 0;
    let mut size = std::mem::size_of::<c_int>();
    let sysctl_ok = unsafe {
        sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut max_per_proc as *mut c_int).cast::<c_void>(),
            &mut size,
            std::ptr::null(),
            0,
        )
    } == 0;
    let kernel_cap = if sysctl_ok && max_per_proc > 0 {
        max_per_proc as u64
    } else {
        10_240
    };

    let hard_cap = if rl.rlim_max == RLIM_INFINITY {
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
        let next = Rlimit {
            rlim_cur: desired,
            rlim_max: rl.rlim_max,
        };
        if unsafe { setrlimit(RLIMIT_NOFILE, &next) } == 0 {
            return Some((before, desired));
        }
    }

    Some((before, before))
}

#[cfg(not(target_os = "macos"))]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    None
}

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
const LOG_ANCHOR_BYTES: usize = 256;

#[cfg(unix)]
fn file_dev_ino(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_dev_ino(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

fn read_exact_at(file: &mut File, pos: u64, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    file.seek(SeekFrom::Start(pos)).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPollOutcome {
    Unchanged,
    /// Only newly appended bytes since the previous poll (even when the 512 KB in-memory
    /// tail window trims older head lines, so callers can parse just the incremental delta).
    Appended(String),
    /// Buffer was initialized, reset, truncated/rewritten in place, rotated to a new inode,
    /// or jumped past a >512 KB burst; reload from `content()`.
    Replaced,
}

#[derive(Default)]
pub struct LogTailer {
    path: Option<PathBuf>,
    dev_ino: Option<(u64, u64)>,
    offset: u64,
    head_anchor: Vec<u8>,
    tail_anchor: Vec<u8>,
    content: String,
}

impl LogTailer {
    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn reset(&mut self) {
        self.path = None;
        self.dev_ino = None;
        self.offset = 0;
        self.head_anchor.clear();
        self.tail_anchor.clear();
        self.content.clear();
    }

    fn reset_position(&mut self) {
        self.offset = 0;
        self.head_anchor.clear();
        self.tail_anchor.clear();
        self.content.clear();
    }

    #[cfg(test)]
    pub fn poll(&mut self, path: &Path) -> bool {
        !matches!(self.poll_delta(path), LogPollOutcome::Unchanged)
    }

    pub fn poll_delta(&mut self, path: &Path) -> LogPollOutcome {
        let mut replaced = false;
        if self.path.as_deref() != Some(path) {
            self.path = Some(path.to_path_buf());
            self.dev_ino = None;
            self.reset_position();
            replaced = true;
        }

        let Ok(meta) = fs::metadata(path) else {
            if !self.content.is_empty() || self.offset > 0 || self.dev_ino.is_some() {
                self.dev_ino = None;
                self.reset_position();
                return LogPollOutcome::Replaced;
            }
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        };

        let cur_dev_ino = file_dev_ino(&meta);
        if self.dev_ino.is_some() && self.dev_ino != cur_dev_ino {
            self.reset_position();
            replaced = true;
        }
        self.dev_ino = cur_dev_ino;

        let len = meta.len();
        if len < self.offset {
            self.reset_position();
            replaced = true;
        }

        let Ok(mut file) = File::open(path) else {
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        };

        // Detect same-length or longer in-place rewrites after truncation (same inode,
        // `len >= self.offset`) by verifying small head and tail byte anchors.
        if !replaced && self.offset > 0 {
            let head_mismatch = !self.head_anchor.is_empty()
                && read_exact_at(&mut file, 0, self.head_anchor.len())
                    .is_none_or(|b| b != self.head_anchor);
            let tail_mismatch = !head_mismatch
                && !self.tail_anchor.is_empty()
                && self.offset >= self.tail_anchor.len() as u64
                && read_exact_at(
                    &mut file,
                    self.offset - self.tail_anchor.len() as u64,
                    self.tail_anchor.len(),
                )
                .is_none_or(|b| b != self.tail_anchor);
            if head_mismatch || tail_mismatch {
                self.reset_position();
                replaced = true;
            }
        }

        if len == self.offset {
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        }

        let unread = len.saturating_sub(self.offset);
        let max_bytes = MAX_IN_MEMORY_LOG_BYTES as u64;
        let jumped_to_tail = unread > max_bytes || (self.offset == 0 && len > max_bytes);
        let start = if jumped_to_tail {
            self.content.clear();
            replaced = true;
            len - max_bytes
        } else {
            self.offset
        };

        if file.seek(SeekFrom::Start(start)).is_err() {
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        }

        // Bound every single read strictly so concurrent log bursts never allocate unbounded RAM.
        let mut delta = Vec::with_capacity((len.saturating_sub(start).min(max_bytes)) as usize);
        if (&mut file).take(max_bytes).read_to_end(&mut delta).is_err() {
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        }

        self.offset = start.saturating_add(delta.len() as u64);
        if delta.is_empty() {
            return if replaced {
                LogPollOutcome::Replaced
            } else {
                LogPollOutcome::Unchanged
            };
        }

        if self.head_anchor.len() < LOG_ANCHOR_BYTES || replaced || jumped_to_tail {
            let head_want = (self.offset.min(LOG_ANCHOR_BYTES as u64)) as usize;
            if let Some(head) = read_exact_at(&mut file, 0, head_want) {
                self.head_anchor = head;
            }
        }
        if delta.len() >= LOG_ANCHOR_BYTES {
            self.tail_anchor = delta[delta.len() - LOG_ANCHOR_BYTES..].to_vec();
        } else if replaced || jumped_to_tail {
            self.tail_anchor = delta.clone();
        } else {
            self.tail_anchor.extend_from_slice(&delta);
            if self.tail_anchor.len() > LOG_ANCHOR_BYTES {
                let drop_n = self.tail_anchor.len() - LOG_ANCHOR_BYTES;
                self.tail_anchor.drain(..drop_n);
            }
        }

        let mut chunk = String::from_utf8_lossy(&delta).into_owned();
        if jumped_to_tail
            && start > 0
            && let Some(nl) = chunk.find('\n')
        {
            chunk.drain(..=nl);
        }

        self.content.push_str(&chunk);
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

        if replaced {
            LogPollOutcome::Replaced
        } else {
            LogPollOutcome::Appended(chunk)
        }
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

        // Multi-megabyte burst triggers bounded tail jump without exceeding MAX_IN_MEMORY_LOG_BYTES.
        let big_line = format!("{{\"msg\":\"{}\"}}\n", "x".repeat(1000));
        let mut big = String::new();
        for _ in 0..800 {
            big.push_str(&big_line);
        }
        std::fs::write(&f2, big.as_bytes()).unwrap();
        assert_eq!(tailer.poll_delta(&f2), LogPollOutcome::Replaced);
        assert!(tailer.content().len() <= MAX_IN_MEMORY_LOG_BYTES);
        assert!(tailer.content().starts_with("{\"msg\":"));

        // Perf item G: appending past the 512 KiB sliding window trims head WITHOUT returning Replaced.
        let mut fh2 = std::fs::OpenOptions::new().append(true).open(&f2).unwrap();
        fh2.write_all(b"{\"msg\":\"incremental-after-512k\"}\n")
            .unwrap();
        drop(fh2);
        assert_eq!(
            tailer.poll_delta(&f2),
            LogPollOutcome::Appended("{\"msg\":\"incremental-after-512k\"}\n".to_string())
        );
        assert!(tailer.content().len() <= MAX_IN_MEMORY_LOG_BYTES);
        assert!(
            tailer
                .content()
                .ends_with("{\"msg\":\"incremental-after-512k\"}\n")
        );

        // #36: Same-length and longer in-place rewrites on the same inode must be detected via anchors.
        let f3 = dir.join("inplace.log");
        std::fs::write(&f3, b"line-aaaa\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-aaaa\n");
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Unchanged);

        // Same-length in-place rewrite (10 bytes -> 10 bytes, same inode!).
        std::fs::write(&f3, b"line-bbbb\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-bbbb\n");

        // Longer in-place rewrite (10 bytes -> 20 bytes, same inode!).
        std::fs::write(&f3, b"line-cccc\nline-dddd\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-cccc\nline-dddd\n");

        let _ = std::fs::remove_dir_all(&dir);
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
