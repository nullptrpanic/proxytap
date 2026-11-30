use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;
use proxytap_core::pac::BUNDLED_GFWLIST_B64;
use proxytap_logger::{LoggerEntry, error};
use thiserror::Error;

use super::{Config, ProxyMode};

static STORE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("读写配置文件失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("序列化配置失败：{0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct ConfigStore {
    app_support_dir: PathBuf,
}

impl ConfigStore {
    pub fn default_app_support_dir() -> PathBuf {
        if let Ok(home) = env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("ProxyTap");
        }
        PathBuf::from(".").join(".proxytap")
    }

    pub fn new(app_support_dir: PathBuf) -> Self {
        Self { app_support_dir }
    }

    pub fn app_support_dir(&self) -> &PathBuf {
        &self.app_support_dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.app_support_dir.join("config.json")
    }

    pub fn user_rules_path(&self) -> PathBuf {
        self.app_support_dir.join("user-rule.txt")
    }

    pub fn gfwlist_path(&self) -> PathBuf {
        self.app_support_dir.join("gfwlist.txt")
    }

    pub fn load(&self) -> Result<Config, ConfigError> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(Config::default());
        }
        let raw = fs::read_to_string(&path)?;
        let raw_obj = serde_json::from_str::<serde_json::Value>(&raw).ok();
        match serde_json::from_str::<Config>(&raw) {
            Ok(mut cfg) => {
                // Migrate legacy configs smoothly:
                // 1) Older `"mode": "manual"` without `system_proxy_enabled` -> PAC mode with system proxy off.
                let has_sysproxy_key = raw_obj
                    .as_ref()
                    .and_then(|v| v.get("system_proxy_enabled"))
                    .is_some();
                if cfg.mode == ProxyMode::Manual && !has_sysproxy_key {
                    cfg.system_proxy_enabled = false;
                    cfg.mode = ProxyMode::Pac;
                }
                // 2) Older `transparent.mitm_enabled` without top-level `mitm` -> migrate enabled flag.
                let has_mitm_key = raw_obj.as_ref().and_then(|v| v.get("mitm")).is_some();
                if !has_mitm_key && cfg.transparent.mitm_enabled {
                    cfg.mitm.enabled = true;
                }
                // 3) Upgrade older configs that had empty MITM rules (before starter rules existed)
                // once while respecting users who explicitly delete all rules (`rules_initialized`).
                if !cfg.mitm.rules_initialized {
                    if cfg.mitm.rules.is_empty() {
                        cfg.mitm.rules = proxytap_mitm::MitmConfig::default_rules();
                    }
                    cfg.mitm.rules_initialized = true;
                }
                Ok(cfg)
            }
            Err(err) => {
                let ts = Local::now().format("%Y%m%d-%H%M%S");
                let backup = self.app_support_dir.join(format!("config.json.bak-{ts}"));
                let _ = fs::rename(&path, &backup);
                let entry = LoggerEntry::new()
                    .with_entry("backup", backup.display().to_string())
                    .with_error(err);
                error!(
                    entry = entry,
                    "corrupt config.json backed up; using defaults"
                );
                Ok(Config::default())
            }
        }
    }

    pub fn save(&self, config: &Config) -> Result<(), ConfigError> {
        fs::create_dir_all(&self.app_support_dir)?;
        let _ = fs::set_permissions(&self.app_support_dir, fs::Permissions::from_mode(0o700));

        let mut payload = serde_json::to_string_pretty(config)?;
        payload.push('\n');
        write_atomic_file(&self.config_path(), payload.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn read_user_rules(&self) -> String {
        fs::read_to_string(self.user_rules_path()).unwrap_or_default()
    }

    pub fn read_user_rules_raw(&self) -> Result<Option<Vec<u8>>, ConfigError> {
        read_optional_file(&self.user_rules_path())
    }

    pub fn write_user_rules(&self, text: &str) -> Result<(), ConfigError> {
        fs::create_dir_all(&self.app_support_dir)?;
        write_atomic_file(&self.user_rules_path(), text.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn restore_user_rules_raw(&self, prev: Option<&[u8]>) -> Result<(), ConfigError> {
        restore_optional_file(&self.user_rules_path(), prev, 0o600)
    }

    pub fn read_gfwlist_b64(&self) -> String {
        fs::read_to_string(self.gfwlist_path())
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| BUNDLED_GFWLIST_B64.to_string())
    }

    pub fn read_gfwlist_b64_raw(&self) -> Result<Option<Vec<u8>>, ConfigError> {
        read_optional_file(&self.gfwlist_path())
    }

    pub fn write_gfwlist_b64(&self, raw_b64: &str) -> Result<(), ConfigError> {
        fs::create_dir_all(&self.app_support_dir)?;
        write_atomic_file(&self.gfwlist_path(), raw_b64.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn restore_gfwlist_b64_raw(&self, prev: Option<&[u8]>) -> Result<(), ConfigError> {
        restore_optional_file(&self.gfwlist_path(), prev, 0o600)
    }
}

fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>, ConfigError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ConfigError::Io(err)),
    }
}

fn restore_optional_file(path: &Path, prev: Option<&[u8]>, mode: u32) -> Result<(), ConfigError> {
    match prev {
        Some(bytes) => write_atomic_file(path, bytes, mode),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ConfigError::Io(err)),
        },
    }
}

fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ConfigError> {
    let seq = STORE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp_path = path.with_file_name(format!(".{name}.{pid}.{seq}.tmp"));
    let res = (|| -> Result<(), ConfigError> {
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(mode)
                .open(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}
