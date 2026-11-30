use std::path::Path;
use std::sync::{Arc, Mutex};

use proxytap_logger::{LoggerEntry, debug, info, warn};

pub const ENV_NODE_USE_SYSTEM_CA: &str = "NODE_USE_SYSTEM_CA";
pub const ENV_NODE_EXTRA_CA_CERTS: &str = "NODE_EXTRA_CA_CERTS";

/// Abstraction over macOS GUI session environment variables (`launchctl getenv/setenv/unsetenv`)
/// so production syncs newly launched Node.js / Electron apps while unit tests stay isolated.
pub trait LaunchEnvBackend: Send + Sync {
    fn getenv(&self, key: &str) -> Option<String>;
    fn setenv(&self, key: &str, value: &str) -> Result<(), String>;
    fn unsetenv(&self, key: &str) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct NoopLaunchEnvBackend;

impl LaunchEnvBackend for NoopLaunchEnvBackend {
    fn getenv(&self, _key: &str) -> Option<String> {
        None
    }

    fn setenv(&self, _key: &str, _value: &str) -> Result<(), String> {
        Ok(())
    }

    fn unsetenv(&self, _key: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Real macOS `launchctl` backend operating strictly on the logged-in user's GUI launchd session
/// (requires no root privileges and resets automatically on logout/reboot).
#[derive(Debug, Default)]
pub struct MacOsLaunchctlEnvBackend;

impl LaunchEnvBackend for MacOsLaunchctlEnvBackend {
    fn getenv(&self, key: &str) -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/bin/launchctl")
                .args(["getenv", key])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let val = String::from_utf8_lossy(&out.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            (!val.is_empty()).then_some(val)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = key;
            None
        }
    }

    fn setenv(&self, key: &str, value: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/bin/launchctl")
                .args(["setenv", key, value])
                .output()
                .map_err(|e| format!("launchctl setenv {key} failed: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "launchctl setenv {key} exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (key, value);
            Ok(())
        }
    }

    fn unsetenv(&self, key: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/bin/launchctl")
                .args(["unsetenv", key])
                .output()
                .map_err(|e| format!("launchctl unsetenv {key} failed: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "launchctl unsetenv {key} exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = key;
            Ok(())
        }
    }
}

#[derive(Debug, Default)]
struct AppliedNodeCaEnv {
    owned_use_system_ca: bool,
    owned_extra_ca_certs: Option<String>,
}

/// Ownership-safe synchronizer for `NODE_USE_SYSTEM_CA=1` and `NODE_EXTRA_CA_CERTS=<mitm-ca.crt>`.
///
/// Guarantees:
/// - Never overwrites a user's pre-existing `NODE_USE_SYSTEM_CA` or third-party/corporate
///   `NODE_EXTRA_CA_CERTS`.
/// - On MITM disable or app shutdown, unsets ONLY variables owned by ProxyTap whose current value
///   still matches what ProxyTap wrote.
/// - On launch with MITM disabled, cleans up any stale `NODE_EXTRA_CA_CERTS` matching ProxyTap's
///   exact `mitm-ca.crt` path left behind by a prior crash without touching third-party paths.
pub struct NodeCaEnvSync {
    backend: Arc<dyn LaunchEnvBackend>,
    applied: Mutex<AppliedNodeCaEnv>,
}

impl NodeCaEnvSync {
    pub fn new(backend: Arc<dyn LaunchEnvBackend>) -> Self {
        Self {
            backend,
            applied: Mutex::new(AppliedNodeCaEnv::default()),
        }
    }

    pub fn sync_for_mitm(&self, active: bool, cert_path: &Path) {
        if active {
            self.apply(cert_path);
        } else {
            self.clear(cert_path);
        }
    }

    fn apply(&self, cert_path: &Path) {
        if !cert_path.exists() {
            return;
        }
        let Ok(mut state) = self.applied.lock() else {
            return;
        };

        // 1. `NODE_USE_SYSTEM_CA=1` (additive trust of macOS Keychain roots for Node 22.15+/24+/26+).
        let current_use_sys = self.backend.getenv(ENV_NODE_USE_SYSTEM_CA);
        if state.owned_use_system_ca {
            if current_use_sys.is_none()
                && let Err(err) = self.backend.setenv(ENV_NODE_USE_SYSTEM_CA, "1")
            {
                let entry = LoggerEntry::new().with_entry("error", err);
                warn!(entry = entry, "failed to re-apply NODE_USE_SYSTEM_CA");
            }
        } else if current_use_sys.is_none() {
            match self.backend.setenv(ENV_NODE_USE_SYSTEM_CA, "1") {
                Ok(()) => {
                    state.owned_use_system_ca = true;
                    info!("applied GUI launchd NODE_USE_SYSTEM_CA=1 for MITM");
                }
                Err(err) => {
                    let entry = LoggerEntry::new().with_entry("error", err);
                    warn!(entry = entry, "failed to set NODE_USE_SYSTEM_CA");
                }
            }
        } else {
            debug!("preserving pre-existing GUI launchd NODE_USE_SYSTEM_CA");
        }

        // 2. `NODE_EXTRA_CA_CERTS=<mitm-ca.crt>` (compatibility for Node/Electron builds that ignore
        //    macOS Keychain unless `NODE_EXTRA_CA_CERTS` is explicitly supplied).
        let cert_str = cert_path.to_string_lossy().into_owned();
        let current_extra = self.backend.getenv(ENV_NODE_EXTRA_CA_CERTS);
        if state.owned_extra_ca_certs.as_deref() == Some(cert_str.as_str()) {
            if current_extra.is_none()
                && let Err(err) = self.backend.setenv(ENV_NODE_EXTRA_CA_CERTS, &cert_str)
            {
                let entry = LoggerEntry::new().with_entry("error", err);
                warn!(entry = entry, "failed to re-apply NODE_EXTRA_CA_CERTS");
            }
        } else if current_extra.is_none() || current_extra.as_deref() == Some(cert_str.as_str()) {
            match self.backend.setenv(ENV_NODE_EXTRA_CA_CERTS, &cert_str) {
                Ok(()) => {
                    state.owned_extra_ca_certs = Some(cert_str.clone());
                    let entry = LoggerEntry::new().with_entry("cert_path", cert_str);
                    info!(
                        entry = entry,
                        "applied GUI launchd NODE_EXTRA_CA_CERTS for MITM"
                    );
                }
                Err(err) => {
                    let entry = LoggerEntry::new().with_entry("error", err);
                    warn!(entry = entry, "failed to set NODE_EXTRA_CA_CERTS");
                }
            }
        } else {
            let entry =
                LoggerEntry::new().with_entry("existing", current_extra.unwrap_or_default());
            info!(
                entry = entry,
                "preserving pre-existing GUI launchd NODE_EXTRA_CA_CERTS"
            );
        }
    }

    fn clear(&self, cert_path: &Path) {
        let Ok(mut state) = self.applied.lock() else {
            return;
        };

        if state.owned_use_system_ca {
            state.owned_use_system_ca = false;
            if self.backend.getenv(ENV_NODE_USE_SYSTEM_CA).as_deref() == Some("1") {
                if let Err(err) = self.backend.unsetenv(ENV_NODE_USE_SYSTEM_CA) {
                    let entry = LoggerEntry::new().with_entry("error", err);
                    warn!(entry = entry, "failed to unset NODE_USE_SYSTEM_CA");
                } else {
                    info!("cleared GUI launchd NODE_USE_SYSTEM_CA");
                }
            }
        }

        let expected_path = state
            .owned_extra_ca_certs
            .take()
            .unwrap_or_else(|| cert_path.to_string_lossy().into_owned());
        if self.backend.getenv(ENV_NODE_EXTRA_CA_CERTS).as_deref() == Some(expected_path.as_str()) {
            if let Err(err) = self.backend.unsetenv(ENV_NODE_EXTRA_CA_CERTS) {
                let entry = LoggerEntry::new().with_entry("error", err);
                warn!(entry = entry, "failed to unset NODE_EXTRA_CA_CERTS");
            } else {
                info!("cleared GUI launchd NODE_EXTRA_CA_CERTS");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::tempdir;

    #[derive(Default)]
    struct FakeLaunchEnv {
        vars: Mutex<HashMap<String, String>>,
    }

    impl FakeLaunchEnv {
        fn with_initial(pairs: &[(&str, &str)]) -> Arc<Self> {
            let mut map = HashMap::new();
            for (k, v) in pairs {
                map.insert((*k).to_string(), (*v).to_string());
            }
            Arc::new(Self {
                vars: Mutex::new(map),
            })
        }

        fn snapshot(&self) -> HashMap<String, String> {
            self.vars.lock().unwrap().clone()
        }
    }

    impl LaunchEnvBackend for FakeLaunchEnv {
        fn getenv(&self, key: &str) -> Option<String> {
            self.vars.lock().unwrap().get(key).cloned()
        }

        fn setenv(&self, key: &str, value: &str) -> Result<(), String> {
            self.vars
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn unsetenv(&self, key: &str) -> Result<(), String> {
            self.vars.lock().unwrap().remove(key);
            Ok(())
        }
    }

    #[test]
    fn apply_and_clear_sets_and_unsets_both_vars_when_initially_unset() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("mitm-ca.crt");
        std::fs::write(&cert, b"CERT").unwrap();

        let env = FakeLaunchEnv::with_initial(&[]);
        let sync = NodeCaEnvSync::new(env.clone());

        sync.sync_for_mitm(true, &cert);
        let snap = env.snapshot();
        assert_eq!(
            snap.get(ENV_NODE_USE_SYSTEM_CA).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            snap.get(ENV_NODE_EXTRA_CA_CERTS).map(String::as_str),
            Some(cert.to_string_lossy().as_ref())
        );

        sync.sync_for_mitm(false, &cert);
        assert!(env.snapshot().is_empty());
    }

    #[test]
    fn preserves_preexisting_corporate_ca_and_user_use_system_ca() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("mitm-ca.crt");
        std::fs::write(&cert, b"CERT").unwrap();

        let env = FakeLaunchEnv::with_initial(&[
            (ENV_NODE_USE_SYSTEM_CA, "1"),
            (ENV_NODE_EXTRA_CA_CERTS, "/etc/ssl/corp-root.pem"),
        ]);
        let sync = NodeCaEnvSync::new(env.clone());

        sync.sync_for_mitm(true, &cert);
        let after_enable = env.snapshot();
        assert_eq!(
            after_enable.get(ENV_NODE_USE_SYSTEM_CA).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            after_enable
                .get(ENV_NODE_EXTRA_CA_CERTS)
                .map(String::as_str),
            Some("/etc/ssl/corp-root.pem")
        );

        // Disabling MITM must NEVER unset user's pre-existing env vars!
        sync.sync_for_mitm(false, &cert);
        let after_disable = env.snapshot();
        assert_eq!(
            after_disable
                .get(ENV_NODE_USE_SYSTEM_CA)
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            after_disable
                .get(ENV_NODE_EXTRA_CA_CERTS)
                .map(String::as_str),
            Some("/etc/ssl/corp-root.pem")
        );
    }

    #[test]
    fn crash_recovery_clear_removes_stale_proxytap_extra_ca_without_touching_third_party() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("mitm-ca.crt");
        std::fs::write(&cert, b"CERT").unwrap();
        let cert_str = cert.to_string_lossy().into_owned();

        // Stale ProxyTap cert path from a prior crashed session -> cleaned up on fresh start.
        let env_stale = FakeLaunchEnv::with_initial(&[(ENV_NODE_EXTRA_CA_CERTS, &cert_str)]);
        let sync_stale = NodeCaEnvSync::new(env_stale.clone());
        sync_stale.sync_for_mitm(false, &cert);
        assert!(env_stale.snapshot().is_empty());

        // External override after apply -> never clobbered on clear.
        let env_ext = FakeLaunchEnv::with_initial(&[]);
        let sync_ext = NodeCaEnvSync::new(env_ext.clone());
        sync_ext.sync_for_mitm(true, &cert);
        env_ext
            .setenv(ENV_NODE_EXTRA_CA_CERTS, "/tmp/custom-user.pem")
            .unwrap();
        sync_ext.sync_for_mitm(false, &cert);
        let snap = env_ext.snapshot();
        assert!(!snap.contains_key(ENV_NODE_USE_SYSTEM_CA));
        assert_eq!(
            snap.get(ENV_NODE_EXTRA_CA_CERTS).map(String::as_str),
            Some("/tmp/custom-user.pem")
        );
    }
}
