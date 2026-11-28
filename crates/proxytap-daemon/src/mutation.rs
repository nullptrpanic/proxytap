use std::collections::BTreeMap;

use crate::{DaemonMode, DaemonRequest, GLOBAL_EXCEPTIONS, SysProxyError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyValue {
    Int(i32),
    String(String),
    StringArray(Vec<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyPatch {
    pub set: BTreeMap<String, ProxyValue>,
    pub remove: Vec<String>,
}

pub fn normalize_connect_host(host: &str) -> String {
    match host.trim() {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_string(),
        other => other.to_string(),
    }
}

pub fn build_patch(req: &DaemonRequest) -> Result<ProxyPatch, SysProxyError> {
    let mut patch = ProxyPatch::default();
    match req {
        DaemonRequest::Apply {
            mode: DaemonMode::Pac,
            pac_url,
            ..
        } => {
            let url = pac_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| SysProxyError::InvalidRequest("缺少 PAC 地址".to_string()))?;
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(1));
            patch.set.insert(
                "ProxyAutoConfigURLString".to_string(),
                ProxyValue::String(url.to_string()),
            );
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(0));
            patch.remove.extend([
                "ProxyAutoConfigJavaScript".to_string(),
                "HTTPProxy".to_string(),
                "HTTPPort".to_string(),
                "HTTPSProxy".to_string(),
                "HTTPSPort".to_string(),
            ]);
        }
        DaemonRequest::Apply {
            mode: DaemonMode::Global,
            http_host,
            http_port,
            ..
        } => {
            if *http_port == 0 {
                return Err(SysProxyError::InvalidRequest(
                    "HTTP 端口不能为 0".to_string(),
                ));
            }
            let host = normalize_connect_host(http_host);
            let port = i32::from(*http_port);
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(1));
            patch
                .set
                .insert("HTTPProxy".to_string(), ProxyValue::String(host.clone()));
            patch
                .set
                .insert("HTTPPort".to_string(), ProxyValue::Int(port));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(1));
            patch
                .set
                .insert("HTTPSProxy".to_string(), ProxyValue::String(host));
            patch
                .set
                .insert("HTTPSPort".to_string(), ProxyValue::Int(port));
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(0));
            patch.set.insert(
                "ExceptionsList".to_string(),
                ProxyValue::StringArray(
                    GLOBAL_EXCEPTIONS.iter().map(|s| (*s).to_string()).collect(),
                ),
            );
            patch.remove.extend([
                "ProxyAutoConfigURLString".to_string(),
                "ProxyAutoConfigJavaScript".to_string(),
            ]);
        }
        DaemonRequest::Clear => {
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(0));
            patch.remove.extend([
                "HTTPProxy".to_string(),
                "HTTPPort".to_string(),
                "HTTPSProxy".to_string(),
                "HTTPSPort".to_string(),
                "ProxyAutoConfigURLString".to_string(),
                "ProxyAutoConfigJavaScript".to_string(),
            ]);
        }
        DaemonRequest::Version => {
            return Err(SysProxyError::InvalidRequest(
                "Version 请求不产生系统代理变更".to_string(),
            ));
        }
    }
    Ok(patch)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppliedProxyOwnership {
    Pac { pac_url: String },
    Global { http_host: String, http_port: u16 },
}

impl AppliedProxyOwnership {
    pub fn from_request(req: &DaemonRequest) -> Option<Self> {
        match req {
            DaemonRequest::Apply {
                mode: DaemonMode::Pac,
                pac_url,
                ..
            } => {
                let url = pac_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some(Self::Pac {
                    pac_url: url.to_string(),
                })
            }
            DaemonRequest::Apply {
                mode: DaemonMode::Global,
                http_host,
                http_port,
                ..
            } if *http_port > 0 => Some(Self::Global {
                http_host: normalize_connect_host(http_host),
                http_port: *http_port,
            }),
            _ => None,
        }
    }
}

/// Returns `true` only when a network service's current proxy configuration still matches
/// the exact settings ProxyTap itself wrote, so crash recovery never clobbers another proxy tool.
pub fn map_matches_ownership(
    map: &BTreeMap<String, ProxyValue>,
    ownership: &AppliedProxyOwnership,
) -> bool {
    match ownership {
        AppliedProxyOwnership::Pac { pac_url } => {
            map.get("ProxyAutoConfigEnable") == Some(&ProxyValue::Int(1))
                && map.get("ProxyAutoConfigURLString") == Some(&ProxyValue::String(pac_url.clone()))
        }
        AppliedProxyOwnership::Global {
            http_host,
            http_port,
        } => {
            let port = i32::from(*http_port);
            let http_matches = map.get("HTTPEnable") == Some(&ProxyValue::Int(1))
                && map.get("HTTPProxy") == Some(&ProxyValue::String(http_host.clone()))
                && map.get("HTTPPort") == Some(&ProxyValue::Int(port));
            let https_matches = map.get("HTTPSEnable") == Some(&ProxyValue::Int(1))
                && map.get("HTTPSProxy") == Some(&ProxyValue::String(http_host.clone()))
                && map.get("HTTPSPort") == Some(&ProxyValue::Int(port));
            http_matches || https_matches
        }
    }
}

pub fn clear_patch() -> ProxyPatch {
    build_patch(&DaemonRequest::Clear).expect("clear patch is always valid")
}

pub fn apply_patch_to_map(map: &mut BTreeMap<String, ProxyValue>, patch: &ProxyPatch) {
    for key in &patch.remove {
        map.remove(key);
    }
    for (key, value) in &patch.set {
        map.insert(key.clone(), value.clone());
    }
}
