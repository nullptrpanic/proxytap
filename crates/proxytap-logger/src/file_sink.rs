use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use log::LevelFilter;

pub const LOG_FILE_NAME: &str = "proxytap.log";
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn default_log_dir() -> PathBuf {
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join("Library")
            .join("Logs")
            .join("ProxyTap");
    }
    PathBuf::from(".").join("logs")
}

pub fn resolve_log_dir(configured: Option<&str>) -> PathBuf {
    let Some(raw) = configured.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_log_dir();
    };
    if raw == "~"
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

pub fn resolve_level_from_env() -> LevelFilter {
    match env::var("PROXYTAP_LOG")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("trace") => LevelFilter::Trace,
        Some("debug") => LevelFilter::Debug,
        Some("info") => LevelFilter::Info,
        Some("warn") | Some("warning") => LevelFilter::Warn,
        Some("error") => LevelFilter::Error,
        Some("off") => LevelFilter::Off,
        _ => LevelFilter::Info,
    }
}

struct FileSinkInner {
    dir: PathBuf,
    max_size_bytes: u64,
    file: Option<File>,
    current_size: u64,
}

impl FileSinkInner {
    fn log_path(&self) -> PathBuf {
        self.dir.join(LOG_FILE_NAME)
    }

    fn ensure_open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            fs::create_dir_all(&self.dir)?;
            let path = self.log_path();
            let file = open_log_file(&path)?;
            self.current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("log file opened"))
    }

    fn truncate_active(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.flush()?;
        } else {
            let path = self.log_path();
            if path.exists() {
                let mut file = open_log_file(&path)?;
                file.set_len(0)?;
                file.seek(SeekFrom::Start(0))?;
                file.flush()?;
                self.file = Some(file);
            }
        }
        self.current_size = 0;
        Ok(())
    }
}

fn open_log_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
}

#[derive(Clone)]
pub struct FileLogHandle {
    inner: Arc<Mutex<FileSinkInner>>,
}

impl FileLogHandle {
    /// Pre-validates (and creates if needed) a candidate log directory AND confirms that
    /// `proxytap.log` inside it can actually be opened for writing/appending without mutating the
    /// live writer handle, so callers fail before committing `config.json` on read-only paths or
    /// path collisions.
    pub fn validate_dir(dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let meta = fs::metadata(dir)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "log path is not a directory",
            ));
        }
        let log_path = dir.join(LOG_FILE_NAME);
        if log_path.exists() {
            let _ = open_log_file(&log_path)?;
        } else {
            let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
            let probe = dir.join(format!(".proxytap-log-probe.{}.{seq}", std::process::id()));
            let res = OpenOptions::new().create_new(true).write(true).open(&probe);
            let _ = fs::remove_file(&probe);
            res?;
        }
        Ok(())
    }

    pub fn set_config(&self, dir: PathBuf, max_size_bytes: u64) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log sink lock poisoned"))?;
        if guard.dir != dir {
            Self::validate_dir(&dir)?;
            let path = dir.join(LOG_FILE_NAME);
            let file = open_log_file(&path)?;
            let current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
            guard.dir = dir;
            guard.file = Some(file);
            guard.current_size = current_size;
        }
        // Only commit the new size limit AFTER directory validation and file open succeed.
        guard.max_size_bytes = max_size_bytes;
        Ok(())
    }

    pub fn current_dir(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|g| g.dir.clone())
            .unwrap_or_else(|_| default_log_dir())
    }

    pub fn log_path(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|g| g.log_path())
            .unwrap_or_else(|_| default_log_dir().join(LOG_FILE_NAME))
    }

    pub fn size_bytes(&self) -> u64 {
        let Ok(guard) = self.inner.lock() else {
            return 0;
        };
        let path = guard.log_path();
        fs::metadata(&path)
            .map(|m| m.len())
            .unwrap_or(guard.current_size)
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log sink lock poisoned"))?;
        guard.truncate_active()
    }
}

pub struct SingleFileWriter {
    inner: Arc<Mutex<FileSinkInner>>,
}

impl SingleFileWriter {
    pub fn new(dir: PathBuf, max_size_bytes: u64) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let path = dir.join(LOG_FILE_NAME);
        let file = open_log_file(&path)?;
        let current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            inner: Arc::new(Mutex::new(FileSinkInner {
                dir,
                max_size_bytes,
                file: Some(file),
                current_size,
            })),
        })
    }

    pub fn handle(&self) -> FileLogHandle {
        FileLogHandle {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Write for SingleFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log sink lock poisoned"))?;
        let incoming = buf.len() as u64;
        if guard.max_size_bytes > 0
            && guard.current_size > 0
            && guard.current_size.saturating_add(incoming) > guard.max_size_bytes
        {
            guard.truncate_active()?;
        }
        let file = guard.ensure_open()?;
        file.write_all(buf)?;
        guard.current_size = guard.current_size.saturating_add(incoming);
        Ok(())
    }

    fn write_fmt(&mut self, fmt: std::fmt::Arguments<'_>) -> io::Result<()> {
        let mut formatted = String::new();
        std::fmt::Write::write_fmt(&mut formatted, fmt)
            .map_err(|_| io::Error::other("failed to format log record"))?;
        self.write_all(formatted.as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log sink lock poisoned"))?;
        if let Some(file) = guard.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

pub fn init_single_file(
    dir: PathBuf,
    max_size_bytes: u64,
    level: LevelFilter,
) -> io::Result<FileLogHandle> {
    let writer = SingleFileWriter::new(dir, max_size_bytes)?;
    let handle = writer.handle();
    crate::init(writer, level)?;
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_config_failure_does_not_mutate_max_size_or_dir() {
        let base =
            std::env::temp_dir().join(format!("proxytap-logger-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let good_dir = base.join("good");
        let blocker_file = base.join("not-a-dir");
        fs::create_dir_all(&good_dir).unwrap();
        fs::write(&blocker_file, b"x").unwrap();

        let writer = SingleFileWriter::new(good_dir.clone(), 4096).unwrap();
        let handle = writer.handle();
        let err = handle.set_config(blocker_file.join("nested"), 128);
        assert!(err.is_err());
        assert_eq!(handle.current_dir(), good_dir);
        assert_eq!(handle.inner.lock().unwrap().max_size_bytes, 4096);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_dir_and_set_config_reject_unwritable_or_directory_log_file() {
        let base = std::env::temp_dir().join(format!(
            "proxytap-logger-validate-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let good_dir = base.join("good");
        let bad_dir = base.join("bad-log-collision");
        fs::create_dir_all(&good_dir).unwrap();
        // Create a subdirectory named `proxytap.log` so opening `proxytap.log` as a file fails!
        fs::create_dir_all(bad_dir.join(LOG_FILE_NAME)).unwrap();

        assert!(FileLogHandle::validate_dir(&bad_dir).is_err());
        let writer = SingleFileWriter::new(good_dir.clone(), 4096).unwrap();
        let handle = writer.handle();
        assert!(handle.set_config(bad_dir, 512).is_err());
        assert_eq!(handle.current_dir(), good_dir);
        assert_eq!(handle.inner.lock().unwrap().max_size_bytes, 4096);

        let _ = fs::remove_dir_all(&base);
    }
}
