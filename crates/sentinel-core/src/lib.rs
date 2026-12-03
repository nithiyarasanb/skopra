pub mod auth;
pub mod config;
pub mod error;
pub mod events;
pub mod features;
pub mod models;
pub mod redact;
pub mod validation;

pub use auth::AuthManager;
pub use config::{
    ensure_private_dir, set_private_file_perms, AlertThresholds, AuthConfig, CollectionIntervals,
    ConfigManager, DnsConfig, DockerConfig, NetworkMonitorConfig, NotificationConfig,
    RetentionConfig, SecurityPolicyConfig, SentinelConfig, VpnConfig,
};
pub use error::{CommandError, SentinelError, SentinelResult};
pub use events::TelemetryEvent;
pub use features::{FeatureDef, FeatureId, FeatureManager, FeatureStateDto, FEATURES};
pub use models::*;
pub use redact::mask_secrets;
