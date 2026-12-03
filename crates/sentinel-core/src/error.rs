use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unified error type for Ubuntu Sentinel backend subsystems.
#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("permission denied: {message} (hint: {hint})")]
    PermissionDenied { message: String, hint: String },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("collector error ({collector}): {message}")]
    Collector { collector: String, message: String },

    #[error("dbus error: {0}")]
    Dbus(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),

    #[error("session locked: unlock Strix to access telemetry or actions")]
    Locked,

    #[error("too many failed login attempts; retry after {retry_after_secs}s")]
    AuthBackoff { retry_after_secs: u64 },

    #[error("invalid password")]
    InvalidCredentials,

    #[error("feature '{feature}' is disabled in Settings -> Features")]
    FeatureDisabled { feature: String },

    #[error("Docker unavailable: {reason}")]
    DockerUnavailable { reason: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl SentinelError {
    /// Returns a machine-readable error code for frontend IPC handling.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "CONFIG_ERROR",
            Self::Validation(_) => "VALIDATION_ERROR",
            Self::PermissionDenied { .. } => "PERMISSION_DENIED",
            Self::Storage(_) => "STORAGE_ERROR",
            Self::Collector { .. } => "COLLECTOR_ERROR",
            Self::Dbus(_) => "DBUS_ERROR",
            Self::Network(_) => "NETWORK_ERROR",
            Self::NotFound(_) => "NOT_FOUND",
            Self::ConfirmationRequired(_) => "CONFIRMATION_REQUIRED",
            Self::Locked => "LOCKED",
            Self::AuthBackoff { .. } => "AUTH_BACKOFF",
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::FeatureDisabled { .. } => "FEATURE_DISABLED",
            Self::DockerUnavailable { .. } => "DOCKER_UNAVAILABLE",
            Self::Io(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                "PERMISSION_DENIED"
            }
            Self::Io(_) => "IO_ERROR",
        }
    }

    /// Converts an `std::io::Error` into a permission error with a clear Linux remediation hint when applicable.
    pub fn from_path_io(path: &str, err: std::io::Error, hint: impl Into<String>) -> Self {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            Self::PermissionDenied {
                message: format!("cannot access {path}: {err}"),
                hint: hint.into(),
            }
        } else {
            Self::Io(err)
        }
    }
}

/// Serializable error response returned across Tauri IPC commands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    pub code: String,
    pub message: String,
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl From<SentinelError> for CommandError {
    fn from(err: SentinelError) -> Self {
        let code = err.code().to_string();
        let retry_after_secs = match &err {
            SentinelError::AuthBackoff { retry_after_secs } => Some(*retry_after_secs),
            _ => None,
        };
        let hint = match &err {
            SentinelError::PermissionDenied { hint, .. } => Some(hint.clone()),
            SentinelError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {
                Some("Ensure your user has read permissions (for example membership in 'adm' or 'systemd-journal') without running Strix as root.".to_string())
            }
            _ => None,
        };
        Self {
            code,
            message: err.to_string(),
            hint,
            retry_after_secs,
        }
    }
}

pub type SentinelResult<T> = Result<T, SentinelError>;
