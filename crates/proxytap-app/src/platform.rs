use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
use objc2_foundation::NSString;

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

pub fn filter_log_lines(content: &str, keyword: &str, max_lines: usize) -> String {
    let kw = keyword.trim().to_ascii_lowercase();
    let matched: Vec<&str> = content
        .lines()
        .filter(|line| kw.is_empty() || line.to_ascii_lowercase().contains(&kw))
        .collect();
    let start = matched.len().saturating_sub(max_lines);
    matched[start..].join("\n")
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
    fn filter_log_lines_is_case_insensitive_and_keeps_tail() {
        let content = "line1 INFO\nline2 ERROR\nline3 error\nline4 INFO";
        assert_eq!(
            filter_log_lines(content, "error", 10),
            "line2 ERROR\nline3 error"
        );
        assert_eq!(filter_log_lines(content, "", 2), "line3 error\nline4 INFO");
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
