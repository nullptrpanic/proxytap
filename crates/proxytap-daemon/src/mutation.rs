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

pub fn apply_patch_to_map(map: &mut BTreeMap<String, ProxyValue>, patch: &ProxyPatch) {
    for key in &patch.remove {
        map.remove(key);
    }
    for (key, value) in &patch.set {
        map.insert(key.clone(), value.clone());
    }
}
