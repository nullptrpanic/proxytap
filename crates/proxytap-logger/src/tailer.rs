use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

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
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn log_tailer_reads_incrementally_handles_truncation_path_switch_and_lossy_utf8() {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("a.log");
        let f2 = dir.path().join("b.log");

        fs::write(&f1, b"first\n").unwrap();
        let mut tailer = LogTailer::default();
        assert!(tailer.poll(&f1));
        assert_eq!(tailer.content(), "first\n");

        assert!(!tailer.poll(&f1));

        let mut fh = fs::OpenOptions::new().append(true).open(&f1).unwrap();
        fh.write_all(b"sec\xffond\n").unwrap();
        drop(fh);
        assert!(tailer.poll(&f1));
        assert!(tailer.content().starts_with("first\nsec"));
        assert!(tailer.content().ends_with("ond\n"));

        fs::write(&f1, b"new\n").unwrap();
        assert!(tailer.poll(&f1));
        assert_eq!(tailer.content(), "new\n");

        fs::write(&f2, b"alt\n").unwrap();
        assert!(tailer.poll(&f2));
        assert_eq!(tailer.content(), "alt\n");

        // Multi-megabyte burst triggers bounded tail jump without exceeding MAX_IN_MEMORY_LOG_BYTES.
        let big_line = format!("{{\"msg\":\"{}\"}}\n", "x".repeat(1000));
        let mut big = String::new();
        for _ in 0..800 {
            big.push_str(&big_line);
        }
        fs::write(&f2, big.as_bytes()).unwrap();
        assert_eq!(tailer.poll_delta(&f2), LogPollOutcome::Replaced);
        assert!(tailer.content().len() <= MAX_IN_MEMORY_LOG_BYTES);
        assert!(tailer.content().starts_with("{\"msg\":"));

        // Appending past the 512 KiB sliding window trims head WITHOUT returning Replaced.
        let mut fh2 = fs::OpenOptions::new().append(true).open(&f2).unwrap();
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

        // Same-length and longer in-place rewrites on the same inode must be detected via anchors.
        let f3 = dir.path().join("inplace.log");
        fs::write(&f3, b"line-aaaa\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-aaaa\n");
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Unchanged);

        // Same-length in-place rewrite (10 bytes -> 10 bytes, same inode!).
        fs::write(&f3, b"line-bbbb\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-bbbb\n");

        // Longer in-place rewrite (10 bytes -> 20 bytes, same inode!).
        fs::write(&f3, b"line-cccc\nline-dddd\n").unwrap();
        assert_eq!(tailer.poll_delta(&f3), LogPollOutcome::Replaced);
        assert_eq!(tailer.content(), "line-cccc\nline-dddd\n");
    }
}
