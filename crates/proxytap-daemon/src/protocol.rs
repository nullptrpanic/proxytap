use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonMode {
    Pac,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonErrorCode {
    RequestNulByte,
    InvalidMachService,
    XpcConnectionCreateFailed,
    XpcMessageCreateFailed,
    HelperTimeout,
    HelperConnectionInterrupted,
    HelperNoResponse,
    HelperNotApprovedOrInvalidSignature,
    HelperUnexpectedResponseType,
    HelperMissingPayload,
    HelperResponseNotUtf8,
    MissingPayloadField,
    PayloadNotUtf8,
    RequestParseFailed,
    InvalidRequest,
    MissingPacUrl,
    ZeroHttpPort,
    VersionNoMutation,
    OpenScPrefsFailed,
    ScPrefsLockTimeout,
    NoNetworkSet,
    ReadActiveServicesFailed,
    ReadAllServicesFailed,
    WriteProxySettingsFailed,
    ScCommitFailed,
    ScApplyFailed,
    ScApplyIncomplete,
    ClearApplyIncomplete,
    PartialServiceUpdateFailed,
    ApplyPacFailed,
    ApplyGlobalFailed,
    ClearSystemProxyFailed,
    DaemonVersionMismatch,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Apply {
        mode: DaemonMode,
        pac_url: Option<String>,
        http_host: String,
        http_port: u16,
    },
    Clear,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<DaemonErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            version: None,
            error_code: None,
            error: None,
        }
    }

    pub fn ok_with_version(version: impl Into<String>) -> Self {
        Self {
            ok: true,
            version: Some(version.into()),
            error_code: None,
            error: None,
        }
    }

    pub fn err_code(code: DaemonErrorCode) -> Self {
        Self {
            ok: false,
            version: None,
            error_code: Some(code),
            error: None,
        }
    }

    pub fn err_code_with_detail(code: DaemonErrorCode, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            version: None,
            error_code: Some(code),
            error: Some(detail.into()),
        }
    }
}
