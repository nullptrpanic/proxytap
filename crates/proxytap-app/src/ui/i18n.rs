use proxytap_core::pac::PacError;
use proxytap_core::{CoreError, ShadowsocksError};
use proxytap_daemon::SysProxyError;
use proxytap_mitm::CaError;
use proxytap_transparent::TransparentError;
use proxytap_tray::{AppLanguage, ConfigError, ControllerError, SsUrlError};

#[inline]
pub const fn tr(lang: AppLanguage, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        AppLanguage::Zh => zh,
        AppLanguage::En => en,
    }
}

fn translate_prefix_or_exact(raw: &str, pairs: &[(&str, &str)]) -> String {
    for &(zh, en) in pairs {
        if raw == zh {
            return en.to_string();
        }
        if let Some(rest) = raw.strip_prefix(zh) {
            let trimmed = rest.trim_start_matches(['：', ':']);
            if trimmed.is_empty() {
                return en.to_string();
            }
            if rest.starts_with(' ') || rest.starts_with('(') {
                return format!("{en}{rest}");
            }
            return format!("{en}: {}", trimmed.trim());
        }
    }
    raw.to_string()
}

pub fn format_transparent_detail(lang: AppLanguage, raw: &str) -> String {
    if lang == AppLanguage::Zh {
        return raw.to_string();
    }
    const BRIDGE_PAIRS: &[(&str, &str)] = &[
        (
            "激活系统扩展超时，请检查系统设置中的网络扩展权限",
            "Timed out activating System Extension. Check Network Extensions in System Settings",
        ),
        (
            "透明代理隧道未能保持连接，请检查系统扩展授权状态",
            "Transparent Proxy tunnel did not stay connected. Check Network Extension permission",
        ),
        (
            "加载透明代理配置超时",
            "Timed out loading Transparent Proxy configuration",
        ),
        (
            "未授予添加代理配置权限，请重新开启透明代理并在系统弹窗中点击「允许」",
            "Proxy configuration permission was denied. Enable Transparent Proxy again and click Allow in the macOS prompt",
        ),
        (
            "保存透明代理网络配置超时",
            "Timed out saving Transparent Proxy network preferences",
        ),
        (
            "保存透明代理网络配置失败",
            "Failed to save Transparent Proxy network preferences",
        ),
        (
            "重载透明代理网络配置超时",
            "Timed out reloading Transparent Proxy network preferences",
        ),
        (
            "重载透明代理网络配置失败",
            "Failed to reload Transparent Proxy network preferences",
        ),
        (
            "同步透明代理配置超时",
            "Timed out syncing Transparent Proxy configuration",
        ),
        (
            "透明代理扩展未返回配置同步确认",
            "Transparent Proxy extension did not acknowledge configuration sync",
        ),
        (
            "透明代理扩展返回了无效的配置同步响应",
            "Transparent Proxy extension returned an invalid configuration sync response",
        ),
        (
            "透明代理扩展拒绝了配置更新",
            "Transparent Proxy extension rejected configuration update",
        ),
        (
            "同步透明代理配置失败",
            "Failed to sync Transparent Proxy configuration",
        ),
        (
            "系统扩展将在重启后生效",
            "System Extension will take effect after restarting macOS",
        ),
        ("激活系统扩展失败", "Failed to activate System Extension"),
        (
            "透明代理配置为空",
            "Transparent proxy configuration is empty",
        ),
        (
            "透明代理配置不是有效 UTF-8",
            "Transparent proxy configuration is not valid UTF-8",
        ),
        (
            "配置 JSON 包含非法空字节",
            "Configuration JSON contains an invalid NUL byte",
        ),
        (
            "启动透明代理隧道失败",
            "Failed to start Transparent Proxy tunnel",
        ),
        ("未知系统错误", "Unknown system error"),
    ];
    translate_prefix_or_exact(raw, BRIDGE_PAIRS)
}

fn format_sysproxy_detail_en(raw: &str) -> String {
    const SYSPROXY_PAIRS: &[(&str, &str)] = &[
        (
            "后台系统代理服务响应超时，请检查系统设置中的登录项与后台权限",
            "Background system proxy helper timed out. Check Login Items & Extensions in System Settings",
        ),
        (
            "后台服务未运行、尚未批准或签名校验未通过",
            "Background helper is not running, not approved yet, or failed code-signature check",
        ),
        (
            "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）",
            "Timed out acquiring SCPreferences lock (may be busy in System Settings or missing root privileges)",
        ),
        (
            "后台系统代理服务连接已中断",
            "Connection to background helper was interrupted",
        ),
        (
            "未收到后台服务响应",
            "No response received from background helper",
        ),
        (
            "后台服务返回了未知响应类型",
            "Background helper returned an unexpected response type",
        ),
        (
            "后台服务响应缺少 payload",
            "Background helper response is missing payload",
        ),
        (
            "请求 JSON 包含非法空字节",
            "Request JSON contains an invalid NUL byte",
        ),
        ("无效的 Mach 服务名", "Invalid Mach service name"),
        ("创建 XPC 连接失败", "Failed to create XPC connection"),
        ("创建 XPC 消息失败", "Failed to create XPC message"),
        ("响应非 UTF-8", "Helper response is not valid UTF-8"),
        ("缺少 payload 字段", "Missing payload field"),
        ("payload 不是有效的 UTF-8", "Payload is not valid UTF-8"),
        ("解析请求失败", "Failed to parse helper request"),
        (
            "无法打开 SCPreferences",
            "Unable to open macOS SCPreferences",
        ),
        (
            "未找到当前网络位置 (SCNetworkSet)",
            "No active macOS network location (SCNetworkSet) found",
        ),
        (
            "读取当前网络服务列表失败",
            "Failed to read active macOS network services",
        ),
        (
            "写入网络服务代理配置失败",
            "Failed to write network service proxy settings",
        ),
        (
            "SCPreferencesCommitChanges 失败",
            "SCPreferencesCommitChanges failed",
        ),
        (
            "SCPreferencesApplyChanges 失败",
            "SCPreferencesApplyChanges failed",
        ),
        ("应用 PAC 失败", "Failed to apply PAC system proxy"),
        ("应用全局代理失败", "Failed to apply global system proxy"),
        ("清除系统代理失败", "Failed to clear system proxy"),
        ("缺少 PAC 地址", "Missing PAC URL"),
        ("HTTP 端口不能为 0", "HTTP port cannot be 0"),
        (
            "Version 请求不产生系统代理变更",
            "Version request does not mutate system proxy",
        ),
    ];
    translate_prefix_or_exact(raw, SYSPROXY_PAIRS)
}

fn format_ss_url_detail_en(raw: &str) -> String {
    const SS_URL_PAIRS: &[(&str, &str)] = &[
        (
            "缺少加密方法与密码分隔符",
            "missing cipher:password separator",
        ),
        ("内容为空", "empty content"),
        ("缺少 @ 分隔符", "missing '@' separator"),
        ("密码为空", "password is empty"),
        ("IPv6 地址缺少 ]", "IPv6 address missing closing ']'"),
        ("缺少端口", "missing port"),
        ("服务器地址为空", "server host is empty"),
        ("Base64 解码失败", "Base64 decode failed"),
        ("UTF-8 解码失败", "UTF-8 decode failed"),
    ];
    translate_prefix_or_exact(raw, SS_URL_PAIRS)
}

pub fn format_controller_error(lang: AppLanguage, err: &ControllerError) -> String {
    if lang == AppLanguage::Zh {
        return err.to_string();
    }
    match err {
        ControllerError::NoServerSelected => {
            "Please add and select a server in Server Settings first.".to_string()
        }
        ControllerError::ServerNotFound => "The selected server was not found.".to_string(),
        ControllerError::Config(cfg_err) => match cfg_err {
            ConfigError::Io(e) => format!("Failed to read or write config file: {e}"),
            ConfigError::Serialize(e) => format!("Failed to serialize configuration: {e}"),
        },
        ControllerError::SsUrl(ss_err) => match ss_err {
            SsUrlError::InvalidScheme => "URL must start with ss://.".to_string(),
            SsUrlError::PluginUnsupported => {
                "Shadowsocks URLs with SIP003 plugins are not supported.".to_string()
            }
            SsUrlError::InvalidFormat(msg) => {
                format!(
                    "Invalid Shadowsocks URL format: {}",
                    format_ss_url_detail_en(msg)
                )
            }
            SsUrlError::UnsupportedCipher(c) => format!("Unsupported encryption method: {c}"),
            SsUrlError::InvalidPort(p) => format!("Invalid port: {p}"),
        },
        ControllerError::Core(core_err) => match core_err {
            CoreError::Runtime(e) => format!("Failed to initialize async runtime: {e}"),
            CoreError::Shadowsocks(ss_err) => match ss_err {
                ShadowsocksError::UnsupportedCipher(c) => {
                    format!("Unsupported Shadowsocks cipher: {c}")
                }
                ShadowsocksError::InvalidListenAddr(a) => {
                    format!("Invalid local HTTP listen address: {a}")
                }
                ShadowsocksError::InvalidServerConfig(m) => {
                    format!("Invalid Shadowsocks server configuration: {m}")
                }
                ShadowsocksError::Io(e) => format!("Failed to start local HTTP proxy: {e}"),
            },
            CoreError::Pac(pac_err) => match pac_err {
                PacError::InvalidBase64(e) => format!("Failed to decode GFWList Base64: {e}"),
                PacError::InvalidUtf8(e) => format!("GFWList content is not valid UTF-8: {e}"),
                PacError::Io(e) => format!("Failed to start local PAC server: {e}"),
                PacError::Download(m) => {
                    let detail = translate_prefix_or_exact(m, &[("代理地址无效", "Invalid proxy URL")]);
                    format!("Failed to download GFWList: {detail}")
                }
            },
            CoreError::NotRunning => "Proxy engine is not running.".to_string(),
            CoreError::LockPoisoned => "Internal proxy engine lock error.".to_string(),
        },
        ControllerError::SysProxy(sys_err) => match sys_err {
            SysProxyError::InvalidRequest(m) => {
                format!("Invalid system proxy request: {}", format_sysproxy_detail_en(m))
            }
            SysProxyError::ServiceManagement(m) => {
                format!("Background helper registration failed: {m}")
            }
            SysProxyError::Xpc(m) | SysProxyError::XpcTransport(m) => {
                format!(
                    "Failed to communicate with system proxy helper: {}",
                    format_sysproxy_detail_en(m)
                )
            }
            SysProxyError::SystemConfiguration(m) => {
                format!(
                    "Failed to update macOS network proxy settings: {}",
                    format_sysproxy_detail_en(m)
                )
            }
            SysProxyError::Serialization(e) => format!("Daemon protocol error: {e}"),
        },
        ControllerError::Transparent(tp_err) => match tp_err {
            TransparentError::NotInApplications => {
                "Move ProxyTap.app to /Applications before enabling Transparent Proxy.".to_string()
            }
            TransparentError::NeedsApproval => {
                "Approve the ProxyTap Network Extension in System Settings → General → Login Items & Extensions → Network Extensions.".to_string()
            }
            TransparentError::Serialization(e) => {
                format!("Failed to serialize transparent proxy config: {e}")
            }
            TransparentError::Bridge(msg) => {
                format!(
                    "Transparent proxy failed: {}",
                    format_transparent_detail(lang, msg)
                )
            }
        },
        ControllerError::TransparentSyncFailed(msg) => {
            format!(
                "Settings were saved to disk, but syncing to the transparent proxy extension failed (previous rules remain active). Save again to retry: {}",
                format_transparent_detail(lang, msg)
            )
        }
        ControllerError::MitmCa(ca_err) => match ca_err {
            CaError::Io(e) => format!("Failed to read or write Root CA file: {e}"),
            CaError::Rcgen(e) => format!("Failed to generate or sign certificate: {e}"),
            CaError::Json(e) => format!("Failed to serialize Root CA metadata: {e}"),
            CaError::Keychain(msg) => {
                let detail = translate_prefix_or_exact(
                    msg,
                    &[
                        (
                            "用户取消了系统授权或安装失败",
                            "Administrator authorization was cancelled or installation failed",
                        ),
                        ("仅支持 macOS 系统钥匙串", "macOS System Keychain only"),
                    ],
                );
                format!("Failed to install or trust Root CA: {detail}")
            }
            CaError::LockPoisoned => "Internal Root CA manager lock error.".to_string(),
        },
        ControllerError::LogIo(io_err) => format!("Failed to read or clear logs: {io_err}"),
        ControllerError::LockPoisoned => "Internal controller state lock error.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_cjk(text: &str) -> bool {
        text.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
    }

    #[test]
    fn english_error_formatting_never_leaks_chinese_prefixes() {
        let samples = vec![
            ControllerError::Core(CoreError::Shadowsocks(
                ShadowsocksError::InvalidServerConfig("bad key".to_string()),
            )),
            ControllerError::Core(CoreError::Shadowsocks(ShadowsocksError::Io(
                std::io::Error::new(std::io::ErrorKind::AddrInUse, "address in use"),
            ))),
            ControllerError::Core(CoreError::Pac(PacError::Download(
                "代理地址无效：bad url".to_string(),
            ))),
            ControllerError::SysProxy(SysProxyError::Xpc(
                "后台系统代理服务响应超时，请检查系统设置中的登录项与后台权限".to_string(),
            )),
            ControllerError::SysProxy(SysProxyError::SystemConfiguration(
                "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）".to_string(),
            )),
            ControllerError::Transparent(TransparentError::Bridge(
                "激活系统扩展失败 (OSSystemExtensionErrorDomain Code=9)".to_string(),
            )),
            ControllerError::Transparent(TransparentError::Bridge("未知系统错误".to_string())),
            ControllerError::SsUrl(SsUrlError::InvalidFormat("缺少端口".to_string())),
            ControllerError::MitmCa(CaError::Keychain(
                "用户取消了系统授权或安装失败".to_string(),
            )),
        ];

        for err in samples {
            let formatted = format_controller_error(AppLanguage::En, &err);
            assert!(
                !has_cjk(&formatted),
                "unexpected CJK leaked in English error: {formatted}"
            );
        }
    }
}
