#![deny(unused)]

mod entry;
mod file_sink;
mod tailer;
use chrono::Local;
pub use entry::*;
pub use file_sink::*;
pub use log;
pub use log::LevelFilter;
use log::kv::{Key, Value};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use std::io;
use std::io::Write;
use std::sync::{Arc, Mutex};
pub use tailer::*;

const ENTRY_KEY: &str = "entry";

#[macro_export]
macro_rules! info {
    (entry = $entry:expr, $($arg:tt)+) => ($crate::log::log!($crate::log::Level::Info, entry=$entry; $($arg)+));
    ($($arg:tt)+) => ($crate::log::log!($crate::log::Level::Info, $($arg)+))
}

#[macro_export]
macro_rules! debug {
    (entry = $entry:expr, $($arg:tt)+) => ($crate::log::log!($crate::log::Level::Debug, entry=$entry; $($arg)+));
    ($($arg:tt)+) => ($crate::log::log!($crate::log::Level::Debug, $($arg)+))
}

#[macro_export]
macro_rules! warn {
    (entry = $entry:expr, $($arg:tt)+) => ($crate::log::log!($crate::log::Level::Warn, entry=$entry; $($arg)+));
    ($($arg:tt)+) => ($crate::log::log!($crate::log::Level::Warn, $($arg)+))
}

#[macro_export]
macro_rules! error {
    (entry = $entry:expr, $($arg:tt)+) => ($crate::log::log!($crate::log::Level::Error, entry=$entry; $($arg)+));
    ($($arg:tt)+) => ($crate::log::log!($crate::log::Level::Error, $($arg)+))
}

#[macro_export]
macro_rules! output {
    (entry = $entry:expr, $($arg:tt)+) => {
        {
            let entry = $entry;
            if entry.is_error() {
                $crate::log::log!($crate::log::Level::Error, entry=entry; $($arg)+)
            } else {
                $crate::log::log!($crate::log::Level::Info, entry=entry; $($arg)+)
            }
        }
    };
}

struct JLogger<W> {
    writer: Arc<Mutex<W>>,
    max_level: LevelFilter,
}

struct RecordEx<'a> {
    record: &'a log::Record<'a>,
}

impl Serialize for RecordEx<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("message", self.record.args())?;
        map.serialize_entry(
            "time",
            &Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        )?;
        if let Some(file) = self.record.file() {
            map.serialize_entry("file", normalize_log_file(file))?;
        }
        if let Some(line) = self.record.line() {
            map.serialize_entry("line", &line)?;
        }
        map.serialize_entry("level", &self.record.level())?;
        map.end()
    }
}

#[derive(Serialize)]
struct RecordEntry<'a> {
    #[serde(flatten)]
    entry: &'a Value<'a>,
    #[serde(flatten)]
    record: RecordEx<'a>,
}

#[derive(Serialize)]
struct RecordFallback<'a> {
    #[serde(flatten)]
    record: RecordEx<'a>,
    logger_error: String,
}

impl<W: Send + Write> log::Log for JLogger<W> {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        if metadata.level() > self.max_level {
            return false;
        }
        // Keep ProxyTap's own logs at the configured level, while suppressing noisy
        // third-party INFO logs (e.g. shadowsocks per-connection chatter) unless DEBUG/TRACE.
        let target = metadata.target();
        if target.starts_with("proxytap") || self.max_level >= LevelFilter::Debug {
            return true;
        }
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if self.max_level < LevelFilter::Debug
            && (is_benign_local_disconnect(record) || is_benign_gpui_window_close_race(record))
        {
            return;
        }

        if let Ok(mut guard) = self.writer.lock() {
            let source = record.key_values();
            let entry = source.get(Key::from_str(ENTRY_KEY));
            let result = if let Some(entry) = entry {
                serde_json::to_string(&RecordEntry {
                    record: RecordEx { record },
                    entry: &entry,
                })
            } else {
                serde_json::to_string(&RecordEx { record })
            };
            let mut line = result.unwrap_or_else(|err| {
                serde_json::to_string(&RecordFallback {
                    record: RecordEx { record },
                    logger_error: err.to_string(),
                })
                .unwrap_or_else(|_| {
                    "{\"message\":\"logger serialization failed\",\"level\":\"ERROR\"}".to_string()
                })
            });
            line.push('\n');
            let _ = guard.write_all(line.as_bytes());
        }
    }

    fn flush(&self) {}
}

fn is_benign_local_disconnect(record: &log::Record) -> bool {
    if !record
        .target()
        .starts_with("shadowsocks_service::local::http")
    {
        return false;
    }
    let msg = record.args().to_string();
    let lower = msg.to_ascii_lowercase();
    lower.contains("connection closed before message completed")
        || lower.contains("broken pipe")
        || lower.contains("connection reset by peer")
        || lower.contains("unexpected end of file")
}

/// Upstream `gpui-pre-macos` removes its window handle before calling `-[NSWindow close]`,
/// which can emit a trailing `windowDidResignKey:` callback for the already-closed window.
fn is_benign_gpui_window_close_race(record: &log::Record) -> bool {
    if !record.target().starts_with("gpui") {
        return false;
    }
    let msg = record.args().to_string();
    msg.contains("handling active status change for window ") && msg.contains("window not found")
}

pub fn init(writer: impl Write + Send + 'static, level: LevelFilter) -> io::Result<()> {
    match try_init(writer, level) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

pub fn normalize_log_file(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("crates/") {
        return rest;
    }
    if let Some((_, after_registry)) = path.split_once(".cargo/registry/src/") {
        if let Some((_, crate_rel)) = after_registry.split_once('/') {
            return crate_rel;
        }
        return after_registry;
    }
    if let Some((_, after_git)) = path.split_once(".cargo/git/checkouts/") {
        return after_git;
    }
    // For any other absolute path, keep `<crate>/src/...` when present or trim leading `/`.
    if path.starts_with('/') {
        if let Some((prefix, after_src)) = path.rsplit_once("/src/") {
            let crate_dir = prefix.rsplit('/').next().unwrap_or("");
            if !crate_dir.is_empty() {
                let start = prefix.len() - crate_dir.len();
                return &path[start..];
            }
            return after_src;
        }
        return path.trim_start_matches('/');
    }
    path
}

fn try_init(writer: impl Write + Send + 'static, level: LevelFilter) -> io::Result<()> {
    log::set_boxed_logger(Box::new(JLogger {
        writer: Arc::new(Mutex::new(writer)),
        max_level: level,
    }))
    .map_err(|err| io::Error::new(io::ErrorKind::AlreadyExists, format!("{}", err)))?;
    log::set_max_level(level);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::{Level, Log, Metadata};

    fn meta(target: &'static str, level: Level) -> Metadata<'static> {
        Metadata::builder().target(target).level(level).build()
    }

    #[test]
    fn third_party_info_logs_are_filtered_until_debug_level() {
        let info_logger = JLogger {
            writer: Arc::new(Mutex::new(Vec::<u8>::new())),
            max_level: LevelFilter::Info,
        };
        assert!(info_logger.enabled(&meta("proxytap_app::ui", Level::Info)));
        assert!(!info_logger.enabled(&meta("proxytap_app::ui", Level::Debug)));
        assert!(!info_logger.enabled(&meta("shadowsocks_service::local", Level::Info)));
        assert!(info_logger.enabled(&meta("shadowsocks_service::local", Level::Warn)));
        assert!(info_logger.enabled(&meta("hyper::proto", Level::Error)));

        let debug_logger = JLogger {
            writer: Arc::new(Mutex::new(Vec::<u8>::new())),
            max_level: LevelFilter::Debug,
        };
        assert!(debug_logger.enabled(&meta("shadowsocks_service::local", Level::Info)));
        assert!(debug_logger.enabled(&meta("shadowsocks_service::local", Level::Debug)));
    }

    #[test]
    fn normalize_log_file_strips_workspace_and_cargo_registry_prefixes() {
        assert_eq!(
            normalize_log_file("crates/proxytap-core/src/pac/updater.rs"),
            "proxytap-core/src/pac/updater.rs"
        );
        assert_eq!(
            normalize_log_file(
                "/Users/dev/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/gpui-pre-0.3.14/src/window.rs"
            ),
            "gpui-pre-0.3.14/src/window.rs"
        );
        assert_eq!(
            normalize_log_file("/Users/dev/.cargo/git/checkouts/foo-123/abcdef/src/lib.rs"),
            "foo-123/abcdef/src/lib.rs"
        );
        assert_eq!(
            normalize_log_file("/Users/dev/work/some-crate/src/net/mod.rs"),
            "some-crate/src/net/mod.rs"
        );
        assert_eq!(normalize_log_file("src/main.rs"), "src/main.rs");
    }

    #[test]
    fn benign_shadowsocks_local_http_disconnects_are_filtered_at_info_level() {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let info_logger = JLogger {
            writer: Arc::clone(&buf),
            max_level: LevelFilter::Info,
        };

        let benign_record = log::Record::builder()
            .args(format_args!(
                "HTTP connection 127.0.0.1:58808 handler failed with error: connection closed before message completed"
            ))
            .level(Level::Error)
            .target("shadowsocks_service::local::http::server")
            .build();
        info_logger.log(&benign_record);
        assert!(buf.lock().unwrap().is_empty());

        let real_err = log::Record::builder()
            .args(format_args!("failed to connect to remote server"))
            .level(Level::Error)
            .target("shadowsocks_service::local::http::server")
            .build();
        info_logger.log(&real_err);
        assert!(
            String::from_utf8(buf.lock().unwrap().clone())
                .unwrap()
                .contains("failed to connect to remote server")
        );

        let debug_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let debug_logger = JLogger {
            writer: Arc::clone(&debug_buf),
            max_level: LevelFilter::Debug,
        };
        debug_logger.log(&benign_record);
        assert!(
            String::from_utf8(debug_buf.lock().unwrap().clone())
                .unwrap()
                .contains("connection closed before message completed")
        );
    }

    #[test]
    fn benign_gpui_post_close_active_status_race_is_filtered_at_info_level() {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let info_logger = JLogger {
            writer: Arc::clone(&buf),
            max_level: LevelFilter::Info,
        };

        let gpui_race = log::Record::builder()
            .args(format_args!(
                "handling active status change for window WindowId(2v5): window not found"
            ))
            .level(Level::Error)
            .target("gpui::window")
            .build();
        info_logger.log(&gpui_race);
        assert!(buf.lock().unwrap().is_empty());

        let debug_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let debug_logger = JLogger {
            writer: Arc::clone(&debug_buf),
            max_level: LevelFilter::Debug,
        };
        debug_logger.log(&gpui_race);
        assert!(
            String::from_utf8(debug_buf.lock().unwrap().clone())
                .unwrap()
                .contains("window not found")
        );
    }
}
