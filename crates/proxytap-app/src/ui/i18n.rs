use proxytap_core::pac::PacError;
use proxytap_core::{CoreError, ShadowsocksError};
use proxytap_daemon::SysProxyError;
use proxytap_i18n::{Key, key, t, t_key, tf};
use proxytap_mitm::CaError;
use proxytap_transparent::TransparentError;
use proxytap_tray::{AppLanguage, ConfigError, ControllerError, SsUrlError};

fn translate_prefix_or_exact(lang: AppLanguage, raw: &str, entries: &[(&str, Key)]) -> String {
    for &(zh_prefix, key) in entries {
        let translated = t_key(lang, key);
        if raw == zh_prefix {
            return translated.to_string();
        }
        if let Some(rest) = raw.strip_prefix(zh_prefix) {
            let trimmed = rest.trim_start_matches(['：', ':']);
            if trimmed.is_empty() {
                return translated.to_string();
            }
            if rest.starts_with(' ') || rest.starts_with('(') {
                return format!("{translated}{rest}");
            }
            return tf!(
                lang,
                "error.detail_pair",
                prefix = translated,
                detail = trimmed.trim()
            );
        }
    }
    raw.to_string()
}

pub fn format_transparent_detail(lang: AppLanguage, raw: &str) -> String {
    const BRIDGE_ENTRIES: &[(&str, Key)] = &[
        (
            "激活系统扩展超时，请检查系统设置中的网络扩展权限",
            key!("error.bridge.activate_timeout"),
        ),
        (
            "透明代理隧道未能保持连接，请检查系统扩展授权状态",
            key!("error.bridge.tunnel_disconnected"),
        ),
        (
            "加载透明代理配置超时",
            key!("error.bridge.load_config_timeout"),
        ),
        (
            "未授予添加代理配置权限，请重新开启透明代理并在系统弹窗中点击「允许」",
            key!("error.bridge.permission_denied"),
        ),
        (
            "保存透明代理网络配置超时",
            key!("error.bridge.save_prefs_timeout"),
        ),
        (
            "保存透明代理网络配置失败",
            key!("error.bridge.save_prefs_failed"),
        ),
        (
            "重载透明代理网络配置超时",
            key!("error.bridge.reload_prefs_timeout"),
        ),
        (
            "重载透明代理网络配置失败",
            key!("error.bridge.reload_prefs_failed"),
        ),
        ("同步透明代理配置超时", key!("error.bridge.sync_timeout")),
        (
            "透明代理扩展未返回配置同步确认",
            key!("error.bridge.sync_no_ack"),
        ),
        (
            "透明代理扩展返回了无效的配置同步响应",
            key!("error.bridge.sync_invalid_response"),
        ),
        (
            "透明代理扩展拒绝了配置更新",
            key!("error.bridge.sync_rejected"),
        ),
        ("同步透明代理配置失败", key!("error.bridge.sync_failed")),
        (
            "系统扩展将在重启后生效",
            key!("error.bridge.reboot_required"),
        ),
        ("激活系统扩展失败", key!("error.bridge.activate_failed")),
        ("透明代理配置为空", key!("error.bridge.empty_config")),
        (
            "透明代理配置不是有效 UTF-8",
            key!("error.bridge.invalid_utf8"),
        ),
        ("配置 JSON 包含非法空字节", key!("error.bridge.nul_byte")),
        (
            "启动透明代理隧道失败",
            key!("error.bridge.start_tunnel_failed"),
        ),
        ("未知系统错误", key!("error.bridge.unknown_system_error")),
    ];
    translate_prefix_or_exact(lang, raw, BRIDGE_ENTRIES)
}

fn format_sysproxy_detail(lang: AppLanguage, raw: &str) -> String {
    const SYSPROXY_ENTRIES: &[(&str, Key)] = &[
        (
            "后台系统代理服务响应超时，请检查系统设置中的登录项与后台权限",
            key!("error.sysproxy_detail.timeout"),
        ),
        (
            "后台服务未运行、尚未批准或签名校验未通过",
            key!("error.sysproxy_detail.not_approved"),
        ),
        (
            "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）",
            key!("error.sysproxy_detail.lock_timeout"),
        ),
        (
            "后台系统代理服务连接已中断",
            key!("error.sysproxy_detail.connection_interrupted"),
        ),
        (
            "未收到后台服务响应",
            key!("error.sysproxy_detail.no_response"),
        ),
        (
            "后台服务返回了未知响应类型",
            key!("error.sysproxy_detail.unexpected_response_type"),
        ),
        (
            "后台服务响应缺少 payload",
            key!("error.sysproxy_detail.missing_response_payload"),
        ),
        (
            "请求 JSON 包含非法空字节",
            key!("error.sysproxy_detail.nul_byte"),
        ),
        (
            "无效的 Mach 服务名",
            key!("error.sysproxy_detail.invalid_mach_service"),
        ),
        (
            "创建 XPC 连接失败",
            key!("error.sysproxy_detail.create_connection_failed"),
        ),
        (
            "创建 XPC 消息失败",
            key!("error.sysproxy_detail.create_message_failed"),
        ),
        (
            "响应非 UTF-8",
            key!("error.sysproxy_detail.response_not_utf8"),
        ),
        (
            "缺少 payload 字段",
            key!("error.sysproxy_detail.missing_payload_field"),
        ),
        (
            "payload 不是有效的 UTF-8",
            key!("error.sysproxy_detail.payload_not_utf8"),
        ),
        (
            "解析请求失败",
            key!("error.sysproxy_detail.parse_request_failed"),
        ),
        (
            "无法打开 SCPreferences",
            key!("error.sysproxy_detail.open_sc_prefs_failed"),
        ),
        (
            "未找到当前网络位置 (SCNetworkSet)",
            key!("error.sysproxy_detail.no_network_set"),
        ),
        (
            "读取当前网络服务列表失败",
            key!("error.sysproxy_detail.read_services_failed"),
        ),
        (
            "写入网络服务代理配置失败",
            key!("error.sysproxy_detail.write_proxy_failed"),
        ),
        (
            "SCPreferencesCommitChanges 失败",
            key!("error.sysproxy_detail.commit_failed"),
        ),
        (
            "SCPreferencesApplyChanges 失败",
            key!("error.sysproxy_detail.apply_failed"),
        ),
        (
            "应用 PAC 失败",
            key!("error.sysproxy_detail.apply_pac_failed"),
        ),
        (
            "应用全局代理失败",
            key!("error.sysproxy_detail.apply_global_failed"),
        ),
        (
            "清除系统代理失败",
            key!("error.sysproxy_detail.clear_failed"),
        ),
        (
            "缺少 PAC 地址",
            key!("error.sysproxy_detail.missing_pac_url"),
        ),
        (
            "HTTP 端口不能为 0",
            key!("error.sysproxy_detail.zero_http_port"),
        ),
        (
            "Version 请求不产生系统代理变更",
            key!("error.sysproxy_detail.version_no_mutation"),
        ),
    ];
    translate_prefix_or_exact(lang, raw, SYSPROXY_ENTRIES)
}

fn format_ss_url_detail(lang: AppLanguage, raw: &str) -> String {
    const SS_URL_ENTRIES: &[(&str, Key)] = &[
        (
            "缺少加密方法与密码分隔符",
            key!("error.ss_url_detail.missing_separator"),
        ),
        ("内容为空", key!("error.ss_url_detail.empty")),
        ("缺少 @ 分隔符", key!("error.ss_url_detail.missing_at")),
        ("密码为空", key!("error.ss_url_detail.empty_password")),
        (
            "IPv6 地址缺少 ]",
            key!("error.ss_url_detail.ipv6_missing_bracket"),
        ),
        ("缺少端口", key!("error.ss_url_detail.missing_port")),
        ("服务器地址为空", key!("error.ss_url_detail.empty_host")),
        ("Base64 解码失败", key!("error.ss_url_detail.base64_failed")),
        ("UTF-8 解码失败", key!("error.ss_url_detail.utf8_failed")),
    ];
    translate_prefix_or_exact(lang, raw, SS_URL_ENTRIES)
}

pub fn format_controller_error(lang: AppLanguage, err: &ControllerError) -> String {
    match err {
        ControllerError::NoServerSelected => {
            t!(lang, "error.controller.no_server_selected").to_string()
        }
        ControllerError::ServerNotFound => {
            t!(lang, "error.controller.server_not_found").to_string()
        }
        ControllerError::Config(cfg_err) => match cfg_err {
            ConfigError::Io(e) => tf!(lang, "error.config.io", detail = e),
            ConfigError::Serialize(e) => tf!(lang, "error.config.serialize", detail = e),
        },
        ControllerError::SsUrl(ss_err) => match ss_err {
            SsUrlError::InvalidScheme => t!(lang, "error.ss_url.invalid_scheme").to_string(),
            SsUrlError::PluginUnsupported => {
                t!(lang, "error.ss_url.plugin_unsupported").to_string()
            }
            SsUrlError::InvalidFormat(msg) => tf!(
                lang,
                "error.ss_url.invalid_format",
                detail = format_ss_url_detail(lang, msg)
            ),
            SsUrlError::UnsupportedCipher(c) => {
                tf!(lang, "error.ss_url.unsupported_cipher", cipher = c)
            }
            SsUrlError::InvalidPort(p) => tf!(lang, "error.ss_url.invalid_port", port = p),
        },
        ControllerError::Core(core_err) => match core_err {
            CoreError::Runtime(e) => tf!(lang, "error.core.runtime", detail = e),
            CoreError::Shadowsocks(ss_err) => match ss_err {
                ShadowsocksError::UnsupportedCipher(c) => {
                    tf!(lang, "error.core.ss_unsupported_cipher", cipher = c)
                }
                ShadowsocksError::InvalidListenAddr(a) => {
                    tf!(lang, "error.core.ss_invalid_listen_addr", addr = a)
                }
                ShadowsocksError::InvalidServerConfig(m) => {
                    tf!(lang, "error.core.ss_invalid_server_config", detail = m)
                }
                ShadowsocksError::Io(e) => tf!(lang, "error.core.ss_io", detail = e),
            },
            CoreError::Pac(pac_err) => match pac_err {
                PacError::InvalidBase64(e) => {
                    tf!(lang, "error.core.pac_invalid_base64", detail = e)
                }
                PacError::InvalidUtf8(e) => tf!(lang, "error.core.pac_invalid_utf8", detail = e),
                PacError::Io(e) => tf!(lang, "error.core.pac_io", detail = e),
                PacError::Download(m) => {
                    let detail = translate_prefix_or_exact(
                        lang,
                        m,
                        &[("代理地址无效", key!("error.pac_detail.invalid_proxy_url"))],
                    );
                    tf!(lang, "error.core.pac_download", detail = detail)
                }
            },
            CoreError::NotRunning => t!(lang, "error.core.not_running").to_string(),
            CoreError::LockPoisoned => t!(lang, "error.core.lock_poisoned").to_string(),
        },
        ControllerError::SysProxy(sys_err) => match sys_err {
            SysProxyError::InvalidRequest(m) => tf!(
                lang,
                "error.sysproxy.invalid_request",
                detail = format_sysproxy_detail(lang, m)
            ),
            SysProxyError::ServiceManagement(m) => {
                tf!(lang, "error.sysproxy.service_management", detail = m)
            }
            SysProxyError::Xpc(m) => tf!(
                lang,
                "error.sysproxy.xpc",
                detail = format_sysproxy_detail(lang, m)
            ),
            SysProxyError::XpcTransport(m) => tf!(
                lang,
                "error.sysproxy.xpc_transport",
                detail = format_sysproxy_detail(lang, m)
            ),
            SysProxyError::SystemConfiguration(m) => tf!(
                lang,
                "error.sysproxy.system_configuration",
                detail = format_sysproxy_detail(lang, m)
            ),
            SysProxyError::Serialization(e) => {
                tf!(lang, "error.sysproxy.serialization", detail = e)
            }
        },
        ControllerError::Transparent(tp_err) => match tp_err {
            TransparentError::NotInApplications => {
                t!(lang, "error.transparent.not_in_applications").to_string()
            }
            TransparentError::NeedsApproval => {
                t!(lang, "error.transparent.needs_approval").to_string()
            }
            TransparentError::Serialization(e) => {
                tf!(lang, "error.transparent.serialization", detail = e)
            }
            TransparentError::Bridge(msg) => tf!(
                lang,
                "error.transparent.bridge",
                detail = format_transparent_detail(lang, msg)
            ),
        },
        ControllerError::TransparentSyncFailed(msg) => tf!(
            lang,
            "error.transparent.sync_failed",
            detail = format_transparent_detail(lang, msg)
        ),
        ControllerError::MitmCa(ca_err) => match ca_err {
            CaError::Io(e) => tf!(lang, "error.mitm_ca.io", detail = e),
            CaError::Rcgen(e) => tf!(lang, "error.mitm_ca.rcgen", detail = e),
            CaError::Json(e) => tf!(lang, "error.mitm_ca.json", detail = e),
            CaError::Keychain(msg) => {
                let detail = translate_prefix_or_exact(
                    lang,
                    msg,
                    &[
                        (
                            "用户取消了系统授权或安装失败",
                            key!("error.ca_detail.auth_cancelled"),
                        ),
                        (
                            "仅支持 macOS 系统钥匙串",
                            key!("error.ca_detail.macos_only"),
                        ),
                    ],
                );
                tf!(lang, "error.mitm_ca.keychain", detail = detail)
            }
            CaError::LockPoisoned => t!(lang, "error.mitm_ca.lock_poisoned").to_string(),
        },
        ControllerError::LogIo(io_err) => tf!(lang, "error.controller.log_io", detail = io_err),
        ControllerError::LockPoisoned => t!(lang, "error.controller.lock_poisoned").to_string(),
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
