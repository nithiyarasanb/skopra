use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::{SkopraError, SkopraResult};
use crate::features::default_feature_map;
use crate::models::{AlertSeverity, NotificationCategory, ProfileLink};
use crate::validation::{
    validate_db_max_mb, validate_docker_socket_path, validate_https_url, validate_interval_secs,
    validate_percentage, validate_retention_days, validate_scan_path, validate_systemd_unit,
    validate_target_host,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CollectionIntervals {
    pub system_secs: u64,
    pub disk_secs: u64,
    pub network_secs: u64,
    pub dns_secs: u64,
    pub firewall_secs: u64,
    pub journal_poll_ms: u64,
    pub retention_cleanup_secs: u64,
}

impl Default for CollectionIntervals {
    fn default() -> Self {
        Self {
            system_secs: 2,
            disk_secs: 15,
            network_secs: 5,
            dns_secs: 30,
            firewall_secs: 3,
            journal_poll_ms: 1000,
            retention_cleanup_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RetentionConfig {
    pub retention_days: u32,
    pub max_db_size_mb: u64,
    pub journald_max_use_mb: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            retention_days: 7,
            max_db_size_mb: 512,
            journald_max_use_mb: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AlertThresholds {
    pub cpu_warn_pct: f64,
    pub cpu_crit_pct: f64,
    pub memory_warn_pct: f64,
    pub memory_crit_pct: f64,
    pub disk_warn_pct: f64,
    pub disk_crit_pct: f64,
    pub inode_warn_pct: f64,
    pub inode_crit_pct: f64,
    pub firewall_burst_count: u64,
    pub firewall_burst_window_secs: u64,
    pub alert_cooldown_secs: u64,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_warn_pct: 85.0,
            cpu_crit_pct: 95.0,
            memory_warn_pct: 85.0,
            memory_crit_pct: 95.0,
            disk_warn_pct: 85.0,
            disk_crit_pct: 95.0,
            inode_warn_pct: 85.0,
            inode_crit_pct: 95.0,
            firewall_burst_count: 25,
            firewall_burst_window_secs: 60,
            alert_cooldown_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsConfig {
    pub test_domains: Vec<String>,
    pub reference_resolvers: Vec<String>,
    pub timeout_ms: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            test_domains: vec![
                "ubuntu.com".to_string(),
                "cloudflare.com".to_string(),
                "google.com".to_string(),
            ],
            reference_resolvers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            timeout_ms: 2500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkMonitorConfig {
    pub ping_targets: Vec<String>,
    pub ufw_log_path: String,
    pub ip_lookup_mode: String,
    pub ip_lookup_cache_hours: u32,
    pub firewall_capture_journal_kernel: bool,
}

impl Default for NetworkMonitorConfig {
    fn default() -> Self {
        Self {
            ping_targets: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            ufw_log_path: "/var/log/ufw.log".to_string(),
            ip_lookup_mode: "hybrid".to_string(),
            ip_lookup_cache_hours: 24,
            firewall_capture_journal_kernel: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NotificationConfig {
    pub enabled: bool,
    pub min_severity: AlertSeverity,
    pub show_desktop_resolved: bool,
    pub categories: BTreeMap<String, bool>,
    pub quiet_hours_enabled: bool,
    pub quiet_hours_start: String,
    pub quiet_hours_end: String,
    pub persist_critical: bool,
    pub show_details_when_locked: bool,
    pub mirror_in_app_toasts: bool,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        let categories = NotificationCategory::ALL
            .iter()
            .map(|c| (c.as_str().to_string(), true))
            .collect();
        Self {
            enabled: true,
            min_severity: AlertSeverity::Warning,
            show_desktop_resolved: false,
            categories,
            quiet_hours_enabled: false,
            quiet_hours_start: "22:00".to_string(),
            quiet_hours_end: "07:00".to_string(),
            persist_critical: true,
            show_details_when_locked: false,
            mirror_in_app_toasts: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AuthConfig {
    pub required: bool,
    pub idle_lock_minutes: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            required: true,
            idle_lock_minutes: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VpnConfig {
    pub connect_timeout_secs: u64,
    pub allow_compression: String,
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 120,
            allow_compression: "asym".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DockerConfig {
    pub socket_path: String,
    pub max_streams: usize,
    pub redact_secrets: bool,
    pub poll_secs: u64,
    pub stats_max_containers: usize,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            socket_path: default_docker_socket_path(),
            max_streams: 3,
            redact_secrets: true,
            poll_secs: 5,
            stats_max_containers: 20,
        }
    }
}

fn default_docker_socket_path() -> String {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let candidate = PathBuf::from(runtime_dir).join("docker.sock");
        if candidate.exists() {
            return candidate.to_string_lossy().to_string();
        }
    }
    "/var/run/docker.sock".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SecurityPolicyConfig {
    /// Default read-only mode prevents firewall modifications without explicit confirmation.
    pub firewall_read_only: bool,
    /// Never auto-restart VPN or network services.
    pub auto_restart_services: bool,
    /// Never automatically change system DNS settings.
    pub auto_modify_dns: bool,
    /// Never expose local APIs publicly.
    pub expose_local_api: bool,
}

impl Default for SecurityPolicyConfig {
    fn default() -> Self {
        Self {
            firewall_read_only: true,
            auto_restart_services: false,
            auto_modify_dns: false,
            expose_local_api: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AuthorConfig {
    pub name: String,
    pub email: String,
    pub github_url: String,
    pub linkedin_url: Option<String>,
    pub website_url: Option<String>,
    pub other_profiles: Vec<ProfileLink>,
}

impl Default for AuthorConfig {
    fn default() -> Self {
        Self {
            name: "Nithiyarasan".to_string(),
            email: "nithiyarasan@tible.com".to_string(),
            github_url: "https://github.com/nithiyarasanb".to_string(),
            linkedin_url: None,
            website_url: None,
            other_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SecurityScannerConfig {
    pub enabled: bool,
    pub schedule_mode: String,
    pub interval_hours: u32,
    pub daily_hour_utc: u8,
    pub av_engine: String,
    pub scan_paths: Vec<String>,
    pub scan_cves: bool,
    pub cve_online_lookup: bool,
    pub max_file_size_mb: u32,
    pub notify_on_findings: bool,
}

impl Default for SecurityScannerConfig {
    fn default() -> Self {
        let mut scan_paths = vec![
            "/tmp".to_string(),
            "/var/tmp".to_string(),
            "/dev/shm".to_string(),
        ];
        if let Ok(home) = std::env::var("HOME") {
            let dl = PathBuf::from(home).join("Downloads");
            if dl.exists() {
                scan_paths.push(dl.to_string_lossy().to_string());
            }
        }
        Self {
            enabled: true,
            schedule_mode: "daily".to_string(),
            interval_hours: 24,
            daily_hour_utc: 2,
            av_engine: "auto".to_string(),
            scan_paths,
            scan_cves: true,
            cve_online_lookup: true,
            max_file_size_mb: 50,
            notify_on_findings: true,
        }
    }
}

/// Complete Skopra configuration persisted with 0600 permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SkopraConfig {
    #[serde(default)]
    pub intervals: CollectionIntervals,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub thresholds: AlertThresholds,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub network: NetworkMonitorConfig,
    #[serde(default)]
    pub notifications: NotificationConfig,
    #[serde(default)]
    pub security: SecurityPolicyConfig,
    #[serde(default)]
    pub author: AuthorConfig,
    #[serde(default)]
    pub security_scanner: SecurityScannerConfig,
    #[serde(default)]
    pub autostart_enabled: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub vpn: VpnConfig,
    #[serde(default)]
    pub service_targets: Vec<String>,
    #[serde(default = "default_feature_map")]
    pub features: BTreeMap<String, bool>,
    #[serde(default)]
    pub docker: DockerConfig,
    #[serde(default)]
    pub new_features_notice_seen: bool,
}

impl Default for SkopraConfig {
    fn default() -> Self {
        Self {
            intervals: CollectionIntervals::default(),
            retention: RetentionConfig::default(),
            thresholds: AlertThresholds::default(),
            dns: DnsConfig::default(),
            network: NetworkMonitorConfig::default(),
            notifications: NotificationConfig::default(),
            security: SecurityPolicyConfig::default(),
            author: AuthorConfig::default(),
            security_scanner: SecurityScannerConfig::default(),
            autostart_enabled: false,
            start_minimized: false,
            auth: AuthConfig::default(),
            vpn: VpnConfig::default(),
            service_targets: Vec::new(),
            features: default_feature_map(),
            docker: DockerConfig::default(),
            new_features_notice_seen: false,
        }
    }
}

impl SkopraConfig {
    /// Validates all configuration invariants before saving or applying.
    pub fn validate(&self) -> SkopraResult<()> {
        validate_interval_secs(self.intervals.system_secs)?;
        validate_interval_secs(self.intervals.disk_secs)?;
        validate_interval_secs(self.intervals.network_secs)?;
        validate_interval_secs(self.intervals.dns_secs)?;
        validate_interval_secs(self.intervals.firewall_secs)?;
        validate_interval_secs(self.intervals.retention_cleanup_secs)?;
        if !(200..=60_000).contains(&self.intervals.journal_poll_ms) {
            return Err(SkopraError::Validation(
                "journal_poll_ms must be between 200 and 60000 ms".into(),
            ));
        }

        validate_retention_days(self.retention.retention_days)?;
        validate_db_max_mb(self.retention.max_db_size_mb)?;

        validate_percentage(self.thresholds.cpu_warn_pct, "CPU warning")?;
        validate_percentage(self.thresholds.cpu_crit_pct, "CPU critical")?;
        validate_percentage(self.thresholds.memory_warn_pct, "Memory warning")?;
        validate_percentage(self.thresholds.memory_crit_pct, "Memory critical")?;
        validate_percentage(self.thresholds.disk_warn_pct, "Disk warning")?;
        validate_percentage(self.thresholds.disk_crit_pct, "Disk critical")?;
        validate_percentage(self.thresholds.inode_warn_pct, "Inode warning")?;
        validate_percentage(self.thresholds.inode_crit_pct, "Inode critical")?;

        if self.thresholds.cpu_warn_pct >= self.thresholds.cpu_crit_pct
            || self.thresholds.memory_warn_pct >= self.thresholds.memory_crit_pct
            || self.thresholds.disk_warn_pct >= self.thresholds.disk_crit_pct
            || self.thresholds.inode_warn_pct >= self.thresholds.inode_crit_pct
        {
            return Err(SkopraError::Validation(
                "warning thresholds must be strictly lower than critical thresholds".into(),
            ));
        }

        for domain in &self.dns.test_domains {
            validate_target_host(domain)?;
        }
        for resolver in &self.dns.reference_resolvers {
            validate_target_host(resolver)?;
        }
        for ping_target in &self.network.ping_targets {
            validate_target_host(ping_target)?;
        }
        let ip_mode = self.network.ip_lookup_mode.trim().to_ascii_lowercase();
        if !matches!(ip_mode.as_str(), "hybrid" | "dns-asn-only" | "local-only") {
            return Err(SkopraError::Validation(
                "network.ip_lookup_mode must be 'hybrid', 'dns-asn-only', or 'local-only'".into(),
            ));
        }
        if !(1..=720).contains(&self.network.ip_lookup_cache_hours) {
            return Err(SkopraError::Validation(
                "network.ip_lookup_cache_hours must be between 1 and 720".into(),
            ));
        }

        if let Some(url) = self.author.linkedin_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_https_url(url)?;
        }
        if let Some(url) = self.author.website_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_https_url(url)?;
        }
        if !self.author.github_url.trim().is_empty() {
            validate_https_url(&self.author.github_url)?;
        }
        for prof in &self.author.other_profiles {
            if !prof.url.trim().is_empty() {
                validate_https_url(&prof.url)?;
            }
        }

        let sched = self.security_scanner.schedule_mode.trim().to_ascii_lowercase();
        if !matches!(sched.as_str(), "manual" | "hourly" | "daily" | "weekly") {
            return Err(SkopraError::Validation(
                "securityScanner.scheduleMode must be 'manual', 'hourly', 'daily', or 'weekly'".into(),
            ));
        }
        let av_eng = self.security_scanner.av_engine.trim().to_ascii_lowercase();
        if !matches!(av_eng.as_str(), "auto" | "clamav" | "native" | "both") {
            return Err(SkopraError::Validation(
                "securityScanner.avEngine must be 'auto', 'clamav', 'native', or 'both'".into(),
            ));
        }
        if !(1..=168).contains(&self.security_scanner.interval_hours) {
            return Err(SkopraError::Validation(
                "securityScanner.intervalHours must be between 1 and 168".into(),
            ));
        }
        if self.security_scanner.daily_hour_utc > 23 {
            return Err(SkopraError::Validation(
                "securityScanner.dailyHourUtc must be 0..=23".into(),
            ));
        }
        if !(1..=512).contains(&self.security_scanner.max_file_size_mb) {
            return Err(SkopraError::Validation(
                "securityScanner.maxFileSizeMb must be between 1 and 512".into(),
            ));
        }
        for sp in &self.security_scanner.scan_paths {
            validate_scan_path(sp)?;
        }

        if self.security.expose_local_api {
            return Err(SkopraError::Validation(
                "exposing local APIs publicly is forbidden by Skopra security policy"
                    .into(),
            ));
        }
        if self.security.auto_restart_services || self.security.auto_modify_dns {
            return Err(SkopraError::Validation(
                "automatic modification of DNS or restart of VPN/network services is prohibited"
                    .into(),
            ));
        }

        if self.auth.idle_lock_minutes > 120 {
            return Err(SkopraError::Validation(
                "idle_lock_minutes must be 0 (off) or between 1 and 120".into(),
            ));
        }
        if !(10..=600).contains(&self.vpn.connect_timeout_secs) {
            return Err(SkopraError::Validation(
                "vpn.connect_timeout_secs must be between 10 and 600".into(),
            ));
        }
        let comp = self.vpn.allow_compression.trim().to_ascii_lowercase();
        if !matches!(comp.as_str(), "asym" | "yes" | "no") {
            return Err(SkopraError::Validation(
                "vpn.allow_compression must be 'asym', 'yes', or 'no'".into(),
            ));
        }
        for unit in &self.service_targets {
            validate_systemd_unit(unit)?;
        }
        validate_docker_socket_path(&self.docker.socket_path)?;
        if !(1..=10).contains(&self.docker.max_streams) {
            return Err(SkopraError::Validation(
                "docker.max_streams must be between 1 and 10".into(),
            ));
        }
        validate_interval_secs(self.docker.poll_secs)?;
        if !(1..=100).contains(&self.docker.stats_max_containers) {
            return Err(SkopraError::Validation(
                "docker.stats_max_containers must be between 1 and 100".into(),
            ));
        }
        for (cat_key, _) in &self.notifications.categories {
            if NotificationCategory::from_str_id(cat_key).is_none() {
                return Err(SkopraError::Validation(format!(
                    "unknown notification category: {cat_key}"
                )));
            }
        }
        Ok(())
    }
}

/// Manages loading, validating, and persisting `SkopraConfig` with safe permissions.
#[derive(Debug, Clone)]
pub struct ConfigManager {
    config_path: PathBuf,
    data_dir: PathBuf,
}

impl ConfigManager {
    /// Resolves XDG-compliant paths (`~/.config/skopra/config.toml` and `~/.local/share/skopra`).
    pub fn from_xdg() -> SkopraResult<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| SkopraError::Config("HOME environment variable is not set".into()))?;
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"))
            .join("skopra");
        let data_dir = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
            .join("skopra");

        Ok(Self {
            config_path: config_dir.join("config.toml"),
            data_dir,
        })
    }

    /// Creates a `ConfigManager` rooted at a custom directory (primarily for tests & isolated runs).
    pub fn with_paths(config_path: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            config_path,
            data_dir,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn auth_path(&self) -> PathBuf {
        self.config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("auth.toml")
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("skopra.db")
    }

    /// Ensures config and data directories exist with `0700` permissions on Linux.
    pub fn ensure_directories(&self) -> SkopraResult<()> {
        if let Some(parent) = self.config_path.parent() {
            ensure_private_dir(parent)?;
        }
        ensure_private_dir(&self.data_dir)?;
        Ok(())
    }

    /// Loads config from disk or initializes a validated default configuration file.
    pub fn load_or_create(&self) -> SkopraResult<SkopraConfig> {
        self.ensure_directories()?;
        if !self.config_path.exists() {
            let defaults = SkopraConfig::default();
            self.save(&defaults)?;
            info!(path = %self.config_path.display(), "created default Skopra config");
            return Ok(defaults);
        }
        let raw = fs::read_to_string(&self.config_path).map_err(|e| {
            SkopraError::from_path_io(
                &self.config_path.display().to_string(),
                e,
                "Check ownership and permissions of config.toml",
            )
        })?;
        match toml::from_str::<SkopraConfig>(&raw) {
            Ok(mut cfg) => {
                cfg.features = crate::features::normalize_feature_map(&cfg.features);
                cfg.notifications.categories.remove("jvm");
                if cfg.validate().is_ok() {
                    Ok(cfg)
                } else {
                    warn!(
                        path = %self.config_path.display(),
                        err = ?cfg.validate().err(),
                        "existing config.toml failed validation; backing up and resetting to defaults"
                    );
                    self.backup_incompatible_config();
                    let defaults = SkopraConfig::default();
                    self.save(&defaults)?;
                    Ok(defaults)
                }
            }
            Err(err) => {
                warn!(
                    path = %self.config_path.display(),
                    %err,
                    "existing config.toml uses incompatible schema; backing up and resetting to defaults"
                );
                self.backup_incompatible_config();
                let defaults = SkopraConfig::default();
                self.save(&defaults)?;
                Ok(defaults)
            }
        }
    }

    fn backup_incompatible_config(&self) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bak = self.config_path.with_extension(format!("toml.bak.{stamp}"));
        if let Err(err) = fs::rename(&self.config_path, &bak) {
            warn!(%err, "failed backing up incompatible config.toml");
        } else {
            set_private_file_perms(&bak);
        }
    }

    /// Validates and atomically writes `config.toml` with `0600` permissions.
    pub fn save(&self, config: &SkopraConfig) -> SkopraResult<()> {
        config.validate()?;
        self.ensure_directories()?;
        let serialized = toml::to_string_pretty(config)
            .map_err(|e| SkopraError::Config(format!("failed to serialize config: {e}")))?;
        let tmp_path = self.config_path.with_extension("toml.tmp");
        fs::write(&tmp_path, serialized)?;
        set_private_file_perms(&tmp_path);
        fs::rename(&tmp_path, &self.config_path)?;
        set_private_file_perms(&self.config_path);
        Ok(())
    }
}

pub fn ensure_private_dir(path: &Path) -> SkopraResult<()> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o700)) {
            warn!(path = %path.display(), %err, "failed to enforce 0700 directory permissions");
        }
    }
    Ok(())
}

pub fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            warn!(path = %path.display(), %err, "failed to enforce 0600 file permissions");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("skopra_cfg_test_{}", std::process::id()));
        let mgr = ConfigManager::with_paths(dir.join("config.toml"), dir.join("data"));
        let mut cfg = mgr.load_or_create().expect("create config");
        assert!(cfg.security.firewall_read_only);
        assert_eq!(cfg.retention.retention_days, 7);

        cfg.thresholds.cpu_warn_pct = 98.0;
        cfg.thresholds.cpu_crit_pct = 90.0;
        assert!(mgr.save(&cfg).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
