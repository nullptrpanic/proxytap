use proxytap_core::pac::PacError;
use proxytap_core::{CoreError, ShadowsocksError};
use proxytap_daemon::{DaemonErrorCode, SysProxyError};
use proxytap_i18n::{Key, key, t, t_key, tf};
use proxytap_mitm::CaError;
use proxytap_traffic::ProtocolReason;
use proxytap_transparent::{TransparentBridgeError, TransparentBridgeErrorCode, TransparentError};
use proxytap_tray::{AppLanguage, ConfigError, ControllerError, SsUrlError, SsUrlFormatReason};

fn format_with_optional_detail(lang: AppLanguage, prefix_key: Key, detail: Option<&str>) -> String {
    let prefix = t_key(lang, prefix_key);
    match detail.map(str::trim).filter(|s| !s.is_empty()) {
        Some(detail) => tf!(lang, "error.detail_pair", prefix = prefix, detail = detail),
        None => prefix.to_string(),
    }
}

pub fn format_protocol_reason(lang: AppLanguage, reason: &ProtocolReason) -> String {
    match reason {
        ProtocolReason::TlsHandshake { version } => {
            tf!(
                lang,
                "traffic.proto_reason.tls_handshake",
                version = version
            )
        }
        ProtocolReason::PlaintextHttp => {
            t!(lang, "traffic.proto_reason.plaintext_http").to_string()
        }
        ProtocolReason::SshBanner { banner } => {
            tf!(lang, "traffic.proto_reason.ssh_banner", banner = banner)
        }
        ProtocolReason::WellKnownPort { port } => {
            tf!(lang, "traffic.proto_reason.well_known_port", port = port)
        }
        ProtocolReason::TcpPassthrough => {
            t!(lang, "traffic.proto_reason.tcp_passthrough").to_string()
        }
    }
}

pub fn format_transparent_bridge_error(lang: AppLanguage, err: &TransparentBridgeError) -> String {
    let key = match err.code {
        TransparentBridgeErrorCode::Unknown => key!("error.bridge.unknown_system_error"),
        TransparentBridgeErrorCode::ActivateTimeout => key!("error.bridge.activate_timeout"),
        TransparentBridgeErrorCode::ActivateFailed => key!("error.bridge.activate_failed"),
        TransparentBridgeErrorCode::LoadConfigTimeout => key!("error.bridge.load_config_timeout"),
        TransparentBridgeErrorCode::LoadConfigFailed => key!("error.bridge.load_config_failed"),
        TransparentBridgeErrorCode::PermissionDenied => key!("error.bridge.permission_denied"),
        TransparentBridgeErrorCode::SavePrefsTimeout => key!("error.bridge.save_prefs_timeout"),
        TransparentBridgeErrorCode::SavePrefsFailed => key!("error.bridge.save_prefs_failed"),
        TransparentBridgeErrorCode::ReloadPrefsTimeout => key!("error.bridge.reload_prefs_timeout"),
        TransparentBridgeErrorCode::ReloadPrefsFailed => key!("error.bridge.reload_prefs_failed"),
        TransparentBridgeErrorCode::SyncTimeout => key!("error.bridge.sync_timeout"),
        TransparentBridgeErrorCode::SyncNoAck => key!("error.bridge.sync_no_ack"),
        TransparentBridgeErrorCode::SyncInvalidResponse => {
            key!("error.bridge.sync_invalid_response")
        }
        TransparentBridgeErrorCode::SyncRejected => key!("error.bridge.sync_rejected"),
        TransparentBridgeErrorCode::SyncFailed => key!("error.bridge.sync_failed"),
        TransparentBridgeErrorCode::EmptyConfig => key!("error.bridge.empty_config"),
        TransparentBridgeErrorCode::InvalidUtf8 => key!("error.bridge.invalid_utf8"),
        TransparentBridgeErrorCode::NulByte => key!("error.bridge.nul_byte"),
        TransparentBridgeErrorCode::StartTunnelFailed => key!("error.bridge.start_tunnel_failed"),
        TransparentBridgeErrorCode::TunnelDisconnected => {
            key!("error.bridge.tunnel_disconnected")
        }
        TransparentBridgeErrorCode::StopUnhealthyTimeout => {
            key!("error.bridge.stop_unhealthy_timeout")
        }
        TransparentBridgeErrorCode::WaitDisconnectTimeout => {
            key!("error.bridge.wait_disconnect_timeout")
        }
        TransparentBridgeErrorCode::NotConfigured => key!("error.bridge.not_configured"),
        TransparentBridgeErrorCode::NotConnected => key!("error.bridge.not_connected"),
        TransparentBridgeErrorCode::StopTimeout => key!("error.bridge.stop_timeout"),
        TransparentBridgeErrorCode::ExtensionVersionMismatch => {
            key!("error.bridge.extension_version_mismatch")
        }
        TransparentBridgeErrorCode::NeedsApproval => key!("error.bridge.needs_approval"),
        TransparentBridgeErrorCode::NotInApplications => key!("error.bridge.not_in_applications"),
        TransparentBridgeErrorCode::NotReady => key!("error.bridge.not_ready"),
    };
    format_with_optional_detail(lang, key, err.detail.as_deref())
}

fn format_daemon_error(lang: AppLanguage, code: DaemonErrorCode, detail: Option<&str>) -> String {
    let key = match code {
        DaemonErrorCode::RequestNulByte => key!("error.sysproxy_detail.nul_byte"),
        DaemonErrorCode::InvalidMachService => key!("error.sysproxy_detail.invalid_mach_service"),
        DaemonErrorCode::XpcConnectionCreateFailed => {
            key!("error.sysproxy_detail.create_connection_failed")
        }
        DaemonErrorCode::XpcMessageCreateFailed => {
            key!("error.sysproxy_detail.create_message_failed")
        }
        DaemonErrorCode::HelperTimeout => key!("error.sysproxy_detail.timeout"),
        DaemonErrorCode::HelperConnectionInterrupted => {
            key!("error.sysproxy_detail.connection_interrupted")
        }
        DaemonErrorCode::HelperNoResponse => key!("error.sysproxy_detail.no_response"),
        DaemonErrorCode::HelperNotApprovedOrInvalidSignature => {
            key!("error.sysproxy_detail.not_approved")
        }
        DaemonErrorCode::HelperUnexpectedResponseType => {
            key!("error.sysproxy_detail.unexpected_response_type")
        }
        DaemonErrorCode::HelperMissingPayload => {
            key!("error.sysproxy_detail.missing_response_payload")
        }
        DaemonErrorCode::HelperResponseNotUtf8 => {
            key!("error.sysproxy_detail.response_not_utf8")
        }
        DaemonErrorCode::MissingPayloadField => {
            key!("error.sysproxy_detail.missing_payload_field")
        }
        DaemonErrorCode::PayloadNotUtf8 => key!("error.sysproxy_detail.payload_not_utf8"),
        DaemonErrorCode::RequestParseFailed => key!("error.sysproxy_detail.parse_request_failed"),
        DaemonErrorCode::InvalidRequest => key!("error.sysproxy_detail.invalid_request"),
        DaemonErrorCode::MissingPacUrl => key!("error.sysproxy_detail.missing_pac_url"),
        DaemonErrorCode::ZeroHttpPort => key!("error.sysproxy_detail.zero_http_port"),
        DaemonErrorCode::VersionNoMutation => key!("error.sysproxy_detail.version_no_mutation"),
        DaemonErrorCode::OpenScPrefsFailed => key!("error.sysproxy_detail.open_sc_prefs_failed"),
        DaemonErrorCode::ScPrefsLockTimeout => key!("error.sysproxy_detail.lock_timeout"),
        DaemonErrorCode::NoNetworkSet => key!("error.sysproxy_detail.no_network_set"),
        DaemonErrorCode::ReadActiveServicesFailed => {
            key!("error.sysproxy_detail.read_services_failed")
        }
        DaemonErrorCode::ReadAllServicesFailed => {
            key!("error.sysproxy_detail.read_all_services_failed")
        }
        DaemonErrorCode::WriteProxySettingsFailed => {
            key!("error.sysproxy_detail.write_proxy_failed")
        }
        DaemonErrorCode::ScCommitFailed => key!("error.sysproxy_detail.commit_failed"),
        DaemonErrorCode::ScApplyFailed => key!("error.sysproxy_detail.apply_failed"),
        DaemonErrorCode::ScApplyIncomplete => key!("error.sysproxy_detail.sc_apply_incomplete"),
        DaemonErrorCode::ClearApplyIncomplete => {
            key!("error.sysproxy_detail.clear_apply_incomplete")
        }
        DaemonErrorCode::PartialServiceUpdateFailed => {
            key!("error.sysproxy_detail.partial_service_update")
        }
        DaemonErrorCode::ApplyPacFailed => key!("error.sysproxy_detail.apply_pac_failed"),
        DaemonErrorCode::ApplyGlobalFailed => key!("error.sysproxy_detail.apply_global_failed"),
        DaemonErrorCode::ClearSystemProxyFailed => key!("error.sysproxy_detail.clear_failed"),
        DaemonErrorCode::DaemonVersionMismatch => key!("error.sysproxy_detail.version_mismatch"),
        DaemonErrorCode::Unknown => key!("error.sysproxy_detail.unknown"),
    };
    format_with_optional_detail(lang, key, detail)
}

fn format_ss_url_reason(lang: AppLanguage, reason: &SsUrlFormatReason) -> String {
    match reason {
        SsUrlFormatReason::Empty => t!(lang, "error.ss_url_detail.empty").to_string(),
        SsUrlFormatReason::MissingAtSeparator => {
            t!(lang, "error.ss_url_detail.missing_at").to_string()
        }
        SsUrlFormatReason::MissingMethodPasswordSeparator => {
            t!(lang, "error.ss_url_detail.missing_separator").to_string()
        }
        SsUrlFormatReason::EmptyPassword => {
            t!(lang, "error.ss_url_detail.empty_password").to_string()
        }
        SsUrlFormatReason::Ipv6MissingClosingBracket => {
            t!(lang, "error.ss_url_detail.ipv6_missing_bracket").to_string()
        }
        SsUrlFormatReason::MissingPort => t!(lang, "error.ss_url_detail.missing_port").to_string(),
        SsUrlFormatReason::EmptyHost => t!(lang, "error.ss_url_detail.empty_host").to_string(),
        SsUrlFormatReason::Base64Decode(detail) => format_with_optional_detail(
            lang,
            key!("error.ss_url_detail.base64_failed"),
            Some(detail),
        ),
        SsUrlFormatReason::Utf8Decode(detail) => {
            format_with_optional_detail(lang, key!("error.ss_url_detail.utf8_failed"), Some(detail))
        }
    }
}

pub fn format_ca_error(lang: AppLanguage, ca_err: &CaError) -> String {
    match ca_err {
        CaError::Io(e) => tf!(lang, "error.mitm_ca.io", detail = e),
        CaError::Rcgen(e) => tf!(lang, "error.mitm_ca.rcgen", detail = e),
        CaError::Json(e) => tf!(lang, "error.mitm_ca.json", detail = e),
        CaError::ReadExistingCertFailed(d) => {
            tf!(lang, "error.mitm_ca.read_existing_cert_failed", detail = d)
        }
        CaError::ReadExistingKeyFailed(d) => {
            tf!(lang, "error.mitm_ca.read_existing_key_failed", detail = d)
        }
        CaError::CorruptedCertPem(d) => {
            tf!(lang, "error.mitm_ca.corrupted_cert_pem", detail = d)
        }
        CaError::CorruptedKeyPem(d) => {
            tf!(lang, "error.mitm_ca.corrupted_key_pem", detail = d)
        }
        CaError::KeyCertMismatch => t!(lang, "error.mitm_ca.key_cert_mismatch").to_string(),
        CaError::MissingCaFiles => t!(lang, "error.mitm_ca.missing_files").to_string(),
        CaError::InvalidPem(d) => tf!(lang, "error.mitm_ca.invalid_pem", detail = d),
        CaError::UnsupportedPlatform => t!(lang, "error.mitm_ca.unsupported_platform").to_string(),
        CaError::CfDataCreationFailed => t!(lang, "error.mitm_ca.cf_data_failed").to_string(),
        CaError::DerParseFailed => t!(lang, "error.mitm_ca.der_parse_failed").to_string(),
        CaError::KeychainAddFailed(d) => {
            tf!(lang, "error.mitm_ca.keychain_add_failed", detail = d)
        }
        CaError::AuthCancelled => t!(lang, "error.mitm_ca.auth_cancelled").to_string(),
        CaError::AuthFailed => t!(lang, "error.mitm_ca.auth_failed").to_string(),
        CaError::ManualTrustRequired(d) => {
            tf!(lang, "error.mitm_ca.manual_trust_required", detail = d)
        }
        CaError::PersistAndRollbackFailed {
            write_err,
            rollback_err,
        } => tf!(
            lang,
            "error.mitm_ca.persist_rollback_failed",
            write_err = write_err,
            rollback_err = rollback_err
        ),
        CaError::LockPoisoned => t!(lang, "error.mitm_ca.lock_poisoned").to_string(),
    }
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
            SsUrlError::InvalidFormat(reason) => tf!(
                lang,
                "error.ss_url.invalid_format",
                detail = format_ss_url_reason(lang, reason)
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
                PacError::EmptyContent => t!(lang, "error.core.pac_empty").to_string(),
                PacError::InvalidBase64(e) => {
                    tf!(lang, "error.core.pac_invalid_base64", detail = e)
                }
                PacError::InvalidUtf8(e) => tf!(lang, "error.core.pac_invalid_utf8", detail = e),
                PacError::InvalidProxyUrl(d) => {
                    tf!(lang, "error.core.pac_invalid_proxy_url", detail = d)
                }
                PacError::HttpStatus(status) => {
                    tf!(lang, "error.core.pac_http_status", status = status)
                }
                PacError::ResponseTooLarge { limit, .. } => {
                    tf!(lang, "error.core.pac_response_too_large", limit = limit)
                }
                PacError::Superseded => t!(lang, "error.core.pac_superseded").to_string(),
                PacError::Download(m) => tf!(lang, "error.core.pac_download", detail = m),
            },
            CoreError::NotRunning => t!(lang, "error.core.not_running").to_string(),
            CoreError::LockPoisoned => t!(lang, "error.core.lock_poisoned").to_string(),
        },
        ControllerError::SysProxy(sys_err) => match sys_err {
            SysProxyError::InvalidRequest { code, detail } => tf!(
                lang,
                "error.sysproxy.invalid_request",
                detail = format_daemon_error(lang, *code, detail.as_deref())
            ),
            SysProxyError::ServiceManagement(m) => {
                tf!(lang, "error.sysproxy.service_management", detail = m)
            }
            SysProxyError::Xpc { code, detail } => tf!(
                lang,
                "error.sysproxy.xpc",
                detail = format_daemon_error(lang, *code, detail.as_deref())
            ),
            SysProxyError::XpcTransport { code, detail } => tf!(
                lang,
                "error.sysproxy.xpc_transport",
                detail = format_daemon_error(lang, *code, detail.as_deref())
            ),
            SysProxyError::SystemConfiguration { code, detail } => tf!(
                lang,
                "error.sysproxy.system_configuration",
                detail = format_daemon_error(lang, *code, detail.as_deref())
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
            TransparentError::Bridge(bridge_err) => tf!(
                lang,
                "error.transparent.bridge",
                detail = format_transparent_bridge_error(lang, bridge_err)
            ),
        },
        ControllerError::TransparentSyncFailed(bridge_err) => tf!(
            lang,
            "error.transparent.sync_failed",
            detail = format_transparent_bridge_error(lang, bridge_err)
        ),
        ControllerError::MitmCa(ca_err) => format_ca_error(lang, ca_err),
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
    fn english_error_and_protocol_formatting_never_leaks_cjk() {
        let samples = vec![
            ControllerError::Core(CoreError::Shadowsocks(
                ShadowsocksError::InvalidServerConfig("bad key".to_string()),
            )),
            ControllerError::Core(CoreError::Shadowsocks(ShadowsocksError::Io(
                std::io::Error::new(std::io::ErrorKind::AddrInUse, "address in use"),
            ))),
            ControllerError::Core(CoreError::Pac(PacError::EmptyContent)),
            ControllerError::Core(CoreError::Pac(PacError::InvalidProxyUrl(
                "bad url".to_string(),
            ))),
            ControllerError::Core(CoreError::Pac(PacError::HttpStatus(503))),
            ControllerError::Core(CoreError::Pac(PacError::ResponseTooLarge {
                actual: Some(9_000_000),
                limit: 5_000_000,
            })),
            ControllerError::Core(CoreError::Pac(PacError::Superseded)),
            ControllerError::SysProxy(SysProxyError::xpc(DaemonErrorCode::HelperTimeout)),
            ControllerError::SysProxy(SysProxyError::sys_config(
                DaemonErrorCode::ScPrefsLockTimeout,
            )),
            ControllerError::SysProxy(SysProxyError::sys_config_with_detail(
                DaemonErrorCode::PartialServiceUpdateFailed,
                "ok=1 failed=1",
            )),
            ControllerError::Transparent(TransparentError::Bridge(
                TransparentBridgeError::with_detail(
                    TransparentBridgeErrorCode::ActivateFailed,
                    "OSSystemExtensionErrorDomain Code=9",
                ),
            )),
            ControllerError::Transparent(TransparentError::Bridge(
                TransparentBridgeError::with_detail(
                    TransparentBridgeErrorCode::ExtensionVersionMismatch,
                    "running=9, expected=10.704.40000",
                ),
            )),
            ControllerError::Transparent(TransparentError::Bridge(TransparentBridgeError::new(
                TransparentBridgeErrorCode::Unknown,
            ))),
            ControllerError::TransparentSyncFailed(TransparentBridgeError::with_detail(
                TransparentBridgeErrorCode::SyncRejected,
                "set_tunnel_settings_failed",
            )),
            ControllerError::SsUrl(SsUrlError::InvalidFormat(SsUrlFormatReason::MissingPort)),
            ControllerError::SsUrl(SsUrlError::InvalidFormat(SsUrlFormatReason::Base64Decode(
                "invalid byte".to_string(),
            ))),
            ControllerError::MitmCa(CaError::AuthCancelled),
            ControllerError::MitmCa(CaError::UnsupportedPlatform),
            ControllerError::MitmCa(CaError::KeyCertMismatch),
            ControllerError::MitmCa(CaError::PersistAndRollbackFailed {
                write_err: "disk full".to_string(),
                rollback_err: "eperm".to_string(),
            }),
        ];

        for err in samples {
            let en = format_controller_error(AppLanguage::En, &err);
            let zh = format_controller_error(AppLanguage::Zh, &err);
            assert!(
                !has_cjk(&en),
                "unexpected CJK leaked in English error: {en}"
            );
            assert!(!zh.is_empty(), "empty Zh formatting for {err:?}");
        }

        let reasons = [
            ProtocolReason::TlsHandshake {
                version: "TLS 1.3".to_string(),
            },
            ProtocolReason::PlaintextHttp,
            ProtocolReason::SshBanner {
                banner: "SSH-2.0".to_string(),
            },
            ProtocolReason::WellKnownPort { port: 443 },
            ProtocolReason::TcpPassthrough,
        ];
        for reason in &reasons {
            let en = format_protocol_reason(AppLanguage::En, reason);
            let zh = format_protocol_reason(AppLanguage::Zh, reason);
            assert!(
                !has_cjk(&en),
                "unexpected CJK in English protocol reason: {en}"
            );
            assert!(!zh.is_empty());
        }
    }
}
