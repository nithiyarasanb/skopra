use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Static host metadata collected once on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub boot_time_unix: i64,
    pub cpu_brand: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub total_memory_bytes: u64,
}

/// Battery telemetry reported from `/sys/class/power_supply` or UPower.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BatteryStatus {
    pub present: bool,
    pub name: String,
    pub percentage: f64,
    pub state: String,
    pub energy_rate_watts: Option<f64>,
    pub time_to_empty_secs: Option<u64>,
    pub time_to_full_secs: Option<u64>,
    pub health_pct: Option<f64>,
    pub ac_connected: bool,
}

/// Live system metrics snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemMetricsSnapshot {
    pub timestamp: DateTime<Utc>,
    pub uptime_secs: u64,
    pub cpu_usage_pct: f64,
    pub cpu_per_core_pct: Vec<f64>,
    pub cpu_temp_celsius: Option<f64>,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub ram_total_bytes: u64,
    pub ram_used_bytes: u64,
    pub ram_available_bytes: u64,
    pub ram_usage_pct: f64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_usage_pct: f64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub disk_read_bytes_per_sec: f64,
    pub disk_write_bytes_per_sec: f64,
    pub process_count: usize,
    pub battery: Option<BatteryStatus>,
}

/// Disk filesystem capacity, inode saturation, and I/O rates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub usage_pct: f64,
    pub inodes_total: u64,
    pub inodes_used: u64,
    pub inodes_free: u64,
    pub inode_usage_pct: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

/// Running Linux process resource summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmd: String,
    pub user: String,
    pub cpu_pct: f64,
    pub memory_bytes: u64,
    pub virtual_memory_bytes: u64,
    pub status: String,
    pub threads: u32,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
}

/// Combined system collector payload sent to UI & storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSnapshotBundle {
    pub host: HostInfo,
    pub metrics: SystemMetricsSnapshot,
    pub disks: Vec<DiskInfo>,
    pub top_processes: Vec<ProcessInfo>,
}

/// Firewall action parsed from UFW, kernel netfilter, or nftables logs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum FirewallAction {
    Block,
    Allow,
    Audit,
    Unknown,
}

impl FirewallAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Allow => "ALLOW",
            Self::Audit => "AUDIT",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "BLOCK" | "DROP" | "REJECT" => Self::Block,
            "ALLOW" | "ACCEPT" => Self::Allow,
            "AUDIT" => Self::Audit,
            _ => Self::Unknown,
        }
    }
}

/// Parsed firewall security event with full netfilter/journal fields & cached IP enrichment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallEvent {
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    pub action: FirewallAction,
    pub source_ip: String,
    pub dest_ip: String,
    pub source_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub protocol: String,
    pub interface_in: Option<String>,
    pub interface_out: Option<String>,
    pub mac: Option<String>,
    pub rule_prefix: String,
    pub source_kind: String,
    pub repeat_count: u32,
    pub raw_summary: String,
    #[serde(default)]
    pub raw_line: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub packet_len: Option<u32>,
    #[serde(default)]
    pub ttl: Option<u16>,
    #[serde(default)]
    pub tos: Option<String>,
    #[serde(default)]
    pub ip_id: Option<String>,
    #[serde(default)]
    pub tcp_flags: Option<String>,
    #[serde(default)]
    pub window_size: Option<u32>,
    #[serde(default)]
    pub fw_mark: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub src_is_private: Option<bool>,
    #[serde(default)]
    pub src_country_code: Option<String>,
    #[serde(default)]
    pub src_country: Option<String>,
    #[serde(default)]
    pub src_asn: Option<String>,
    #[serde(default)]
    pub src_org: Option<String>,
    #[serde(default)]
    pub src_rdns: Option<String>,
    #[serde(default)]
    pub dst_country_code: Option<String>,
    #[serde(default)]
    pub dst_asn: Option<String>,
}

/// IP-based aggregation for repeated connection attempts & blocking bursts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallIpSummary {
    pub source_ip: String,
    pub total_events: u64,
    pub block_count: u64,
    pub allow_count: u64,
    pub top_dest_ports: Vec<u16>,
    pub interfaces: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub is_burst: bool,
}

/// Overall firewall collector health & read-only enforcement state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatus {
    pub ufw_installed: bool,
    pub nft_installed: bool,
    pub ufw_active: Option<bool>,
    pub log_path: String,
    pub log_readable: bool,
    pub permission_error: Option<String>,
    pub read_only_mode: bool,
    pub events_24h: u64,
    pub blocked_24h: u64,
    pub allowed_24h: u64,
    pub active_burst_ips: Vec<String>,
}

/// DNS Response Code classification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    Refused,
    Timeout,
    NetworkError,
    Other,
}

impl DnsRcode {
    pub fn from_code(code: u16) -> Self {
        match code {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            5 => Self::Refused,
            _ => Self::Other,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::FormErr => "FORMERR",
            Self::ServFail => "SERVFAIL",
            Self::NxDomain => "NXDOMAIN",
            Self::Refused => "REFUSED",
            Self::Timeout => "TIMEOUT",
            Self::NetworkError => "NETWORK_ERROR",
            Self::Other => "OTHER",
        }
    }
}

/// Single DNS probe result against a target server and domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProbeResult {
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    pub server: String,
    pub domain: String,
    pub rcode: DnsRcode,
    pub latency_ms: f64,
    pub resolved_ips: Vec<String>,
    pub success: bool,
    pub error_detail: Option<String>,
}

/// Diagnostic classification distinguishing DNS issues from internet outages & VPN transitions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DnsDiagnosisCause {
    Healthy,
    DnsFailure,
    InternetDown,
    VpnTransitionIssue,
    PartialFailure,
}

/// Comprehensive non-destructive DNS diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsDiagnosticReport {
    pub timestamp: DateTime<Utc>,
    pub configured_servers: Vec<String>,
    pub active_dns_server: Option<String>,
    pub resolver_mode: String,
    pub server_changed: bool,
    pub previous_servers: Vec<String>,
    pub internet_reachable: bool,
    pub dns_healthy: bool,
    pub vpn_active: bool,
    pub suspected_cause: DnsDiagnosisCause,
    pub probes: Vec<DnsProbeResult>,
    pub recommendations: Vec<String>,
}

/// Logical Linux network interface role classification for UI & topology grouping.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum NetworkInterfaceKind {
    Wifi,
    Ethernet,
    Vpn,
    Bridge,
    Veth,
    Loopback,
    #[default]
    Virtual,
}

/// Network interface state and traffic counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub oper_state: String,
    pub mac: Option<String>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub mtu: u32,
    pub is_wireless: bool,
    pub is_vpn: bool,
    #[serde(default)]
    pub kind: NetworkInterfaceKind,
    #[serde(default)]
    pub master: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub rx_rate_bps: f64,
    pub tx_rate_bps: f64,
}

/// Wi-Fi radio and association metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiStatus {
    pub available: bool,
    pub connected: bool,
    pub interface: Option<String>,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub frequency_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub signal_quality_pct: Option<u8>,
    pub noise_dbm: Option<i32>,
    pub rx_bitrate_mbps: Option<f64>,
    pub tx_bitrate_mbps: Option<f64>,
    pub tx_retries: Option<u64>,
    pub link_state: String,
}

/// VPN connection state across OpenVPN, OpenVPN3, and NetworkManager.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnConnection {
    pub name: String,
    pub provider: String,
    pub state: String,
    pub interface: Option<String>,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub service_unit: Option<String>,
    pub details: String,
}

/// Imported or system OpenVPN3 profile metadata (no secrets/credentials included).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenVpn3ProfileInfo {
    pub name: String,
    pub dbus_path: Option<String>,
    pub persistent: bool,
    pub active_state: String,
    pub active_session_path: Option<String>,
    pub service_unit: Option<String>,
    pub managed_by: String,
    pub details: String,
}

/// Live OpenVPN3 connection / OAuth2 browser authentication state event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenVpn3AuthPrompt {
    pub session_path: String,
    pub config_name: String,
    pub auth_kind: String,
    pub auth_url: Option<String>,
    pub message: String,
    pub timestamp: DateTime<Utc>,
}

/// ICMP/TCP latency and packet loss sample.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPingStats {
    pub target: String,
    pub transmitted: u32,
    pub received: u32,
    pub packet_loss_pct: f64,
    pub avg_latency_ms: Option<f64>,
    pub min_latency_ms: Option<f64>,
    pub max_latency_ms: Option<f64>,
}

/// Network/VPN/Sleep transition event stored in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEvent {
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub interface: Option<String>,
    pub summary: String,
    pub details: String,
}

/// Main-table kernel IPv4 route summary for topology visualization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRouteSummary {
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<u32>,
}

/// Unified network & VPN snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub timestamp: DateTime<Utc>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub default_gateway: Option<String>,
    pub default_interface: Option<String>,
    pub nm_connectivity: String,
    pub wifi: WifiStatus,
    pub vpn_connections: Vec<VpnConnection>,
    pub ping_stats: Vec<NetworkPingStats>,
    #[serde(default)]
    pub routes: Vec<NetworkRouteSummary>,
    #[serde(default)]
    pub listening_tcp_count: Option<u32>,
    #[serde(default)]
    pub listening_udp_count: Option<u32>,
}

/// systemd-journald entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub cursor: String,
    pub timestamp: DateTime<Utc>,
    pub unit: Option<String>,
    pub syslog_identifier: Option<String>,
    pub pid: Option<u32>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    pub priority: u8,
    pub severity: String,
    pub category: String,
    pub hostname: Option<String>,
    pub message: String,
}

/// systemd-journald retention configuration view (independent from Skopra SQLite retention).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalRetentionInfo {
    pub disk_usage: String,
    pub configured_max_use: Option<String>,
    pub configured_max_file_sec: Option<String>,
    pub config_path: String,
    pub permission_error: Option<String>,
}

/// Alert severity.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "warning" => Self::Warning,
            _ => Self::Info,
        }
    }
}

/// Alert lifecycle state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AlertState {
    Active,
    Acknowledged,
    Resolved,
}

impl AlertState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "acknowledged" => Self::Acknowledged,
            "resolved" => Self::Resolved,
            _ => Self::Active,
        }
    }
}

/// Persisted alert record managed by the centralized Alert Engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRecord {
    pub id: String,
    pub fingerprint: String,
    pub category: String,
    pub severity: AlertSeverity,
    pub state: AlertState,
    pub title: String,
    pub message: String,
    pub source: String,
    pub metric_value: Option<f64>,
    pub threshold_value: Option<f64>,
    pub first_triggered_at: DateTime<Utc>,
    pub last_triggered_at: DateTime<Utc>,
    pub occurrence_count: u64,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub notified: bool,
}

/// Historical time-series point for charts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricHistoryPoint {
    pub timestamp: DateTime<Utc>,
    pub cpu_usage_pct: f64,
    pub cpu_temp_celsius: Option<f64>,
    pub ram_usage_pct: f64,
    pub swap_usage_pct: f64,
    pub load_avg_1m: f64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub disk_read_bytes_per_sec: f64,
    pub disk_write_bytes_per_sec: f64,
}

/// SQLite storage and retention statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageStats {
    pub db_path: String,
    pub db_size_bytes: u64,
    pub max_db_size_mb: u64,
    pub retention_days: u32,
    pub metrics_count: i64,
    pub firewall_count: i64,
    pub dns_count: i64,
    pub network_events_count: i64,
    pub alerts_count: i64,
    #[serde(default)]
    pub ip_lookup_count: i64,
    #[serde(default)]
    pub scan_runs_count: i64,
    #[serde(default)]
    pub cve_findings_count: i64,
    pub oldest_record_ts: Option<DateTime<Utc>>,
}

/// Phase 13: OpenVPN3 interactive session connection state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum VpnSessionState {
    Disconnected,
    Connecting,
    AwaitingAuth,
    Connected,
    Disconnecting,
    Error,
}

impl VpnSessionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::AwaitingAuth => "awaiting-auth",
            Self::Connected => "connected",
            Self::Disconnecting => "disconnecting",
            Self::Error => "error",
        }
    }
}

/// Phase 13: Live managed OpenVPN3 profile session state (never persists OAuth URLs or tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnSessionInfo {
    pub profile: String,
    pub config_path: Option<String>,
    pub session_path: Option<String>,
    pub state: VpnSessionState,
    pub since: Option<DateTime<Utc>>,
    pub connected_secs: Option<u64>,
    pub interface: Option<String>,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub message: String,
    pub timeout_remaining_secs: Option<u64>,
    /// Presence flag only: UI requests/opens the OAuth URL without persisting it.
    pub oauth_pending: bool,
}

/// Phase 13: Audited VPN connect/disconnect/cancel lifecycle event (no secrets or URLs).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnEventRecord {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub profile: String,
    pub action: String,
    pub outcome: String,
    pub detail: Option<String>,
}

/// Phase 14: Local lock screen state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AuthLockState {
    Unset,
    Locked,
    Unlocked,
}

/// Phase 14: Safe frontend auth status view (zero cryptographic material exposed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthStatus {
    pub status: AuthLockState,
    pub retry_after_secs: u64,
    pub required: bool,
    pub idle_lock_minutes: u32,
}

/// Phase 15: Per-service systemd & cgroup v2 resource metrics snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSnapshot {
    pub timestamp: DateTime<Utc>,
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub cgroup_accounting: bool,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub tasks: Option<u64>,
    pub io_read_bps: Option<f64>,
    pub io_write_bps: Option<f64>,
    pub restarts: u32,
    pub active_enter_timestamp_usec: Option<u64>,
    pub uptime_secs: Option<u64>,
}

/// Phase 15: Discovered systemd service candidate for watchlist configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceUnitCandidate {
    pub unit: String,
    pub description: String,
    pub active_state: String,
    pub sub_state: String,
    pub watched: bool,
    pub suggested: bool,
}

/// Phase 15: Detailed service view combining live snapshot + recent history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDetail {
    pub snapshot: ServiceSnapshot,
    pub history: Vec<ServiceSnapshot>,
    pub journal_lines: Vec<JournalEntry>,
}

/// Phase 15: Declarative metric catalog entry exported for dashboard pickers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricCatalogEntry {
    pub name: String,
    pub unit: String,
    pub description: String,
    pub source_feature: Option<String>,
    pub label_keys: Vec<String>,
    pub known_labels: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricSeriesQuery {
    pub metric: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricQueryRequest {
    pub series: Vec<MetricSeriesQuery>,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub step_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricDataPoint {
    pub timestamp: DateTime<Utc>,
    pub value: f64,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricSeriesResult {
    pub metric: String,
    pub unit: String,
    pub label: String,
    pub points: Vec<MetricDataPoint>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PanelType {
    TimeSeries,
    Stat,
    Gauge,
    Bar,
    Table,
    StateTimeline,
    Heatmap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelThreshold {
    pub value: f64,
    pub tone: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelDef {
    pub id: String,
    pub title: String,
    pub panel_type: PanelType,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub unit: String,
    pub queries: Vec<MetricSeriesQuery>,
    #[serde(default)]
    pub thresholds: Vec<PanelThreshold>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardDef {
    pub id: String,
    pub title: String,
    pub builtin: bool,
    pub updated_at: DateTime<Utc>,
    pub panels: Vec<PanelDef>,
}

/// Phase 17: Notification category identifiers matching feature gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NotificationCategory {
    Alerts,
    System,
    Network,
    Vpn,
    Services,
    Security,
    Docker,
    Firewall,
    Dns,
    Journal,
}

impl NotificationCategory {
    pub const ALL: [NotificationCategory; 10] = [
        Self::Alerts,
        Self::System,
        Self::Network,
        Self::Vpn,
        Self::Services,
        Self::Security,
        Self::Docker,
        Self::Firewall,
        Self::Dns,
        Self::Journal,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alerts => "alerts",
            Self::System => "system",
            Self::Network => "network",
            Self::Vpn => "vpn",
            Self::Services => "services",
            Self::Security => "security",
            Self::Docker => "docker",
            Self::Firewall => "firewall",
            Self::Dns => "dns",
            Self::Journal => "journal",
        }
    }

    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alerts" => Some(Self::Alerts),
            "system" => Some(Self::System),
            "network" => Some(Self::Network),
            "vpn" => Some(Self::Vpn),
            "services" | "service" => Some(Self::Services),
            "security" | "antivirus" | "cve" | "clamav" => Some(Self::Security),
            "docker" => Some(Self::Docker),
            "firewall" => Some(Self::Firewall),
            "dns" => Some(Self::Dns),
            "journal" => Some(Self::Journal),
            _ => None,
        }
    }

    pub fn required_feature_str(&self) -> Option<&'static str> {
        match self {
            Self::Firewall => Some("firewallMonitor"),
            Self::Dns => Some("dnsDiagnostics"),
            Self::Journal => Some("journalViewer"),
            Self::Vpn => Some("vpnManager"),
            Self::Services => Some("serviceMonitoring"),
            Self::Security => Some("securityScanner"),
            Self::Docker => Some("dockerLogs"),
            Self::Alerts | Self::System | Self::Network => None,
        }
    }
}

/// Phase 17/20: Notification server capability snapshot, GNOME banner state & mute status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationCapabilitiesStatus {
    pub server_reachable: bool,
    pub supports_actions: bool,
    pub supports_persistence: bool,
    pub supports_body_markup: bool,
    pub muted_until: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub desktop_entry_id: Option<String>,
    #[serde(default)]
    pub resolved_desktop_file: bool,
    #[serde(default)]
    pub gnome_banners_enabled: Option<bool>,
    #[serde(default)]
    pub running_as_root: bool,
    #[serde(default)]
    pub session_bus_available: bool,
    #[serde(default)]
    pub last_delivered_id: Option<u32>,
}

/// Phase 20: Explicit outcome reported when triggering/testing a desktop notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationTestOutcome {
    pub desktop_delivered: bool,
    pub dbus_notification_id: Option<u32>,
    pub fallback_toast_shown: bool,
    pub suppressed_reason: Option<String>,
    pub error: Option<String>,
    pub summary: String,
    pub capabilities: NotificationCapabilitiesStatus,
}

/// Phase 17: In-app toast payload when desktop notification server is unavailable or fallback fires.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiToastPayload {
    pub category: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub body: String,
    pub target: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Phase 17: Navigation deep-link payload emitted on `telemetry://navigate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiNavigatePayload {
    pub route: String,
    pub param: Option<String>,
}

/// Phase 18: Docker Engine Unix-socket status classification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DockerConnectionState {
    Ok,
    NotInstalled,
    DaemonNotRunning,
    PermissionDenied,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerStatusDto {
    pub state: DockerConnectionState,
    pub socket_path: String,
    pub version: Option<String>,
    pub api_version: Option<String>,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerContainerInfo {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub health: Option<String>,
    pub status: String,
    pub compose_project: Option<String>,
    pub created_unix: i64,
    pub restarts: u64,
    pub ports: Vec<String>,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerContainerDetail {
    pub container: DockerContainerInfo,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerLogLine {
    pub stream: String,
    pub timestamp: Option<String>,
    pub text: String,
    pub level: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerLogBatch {
    pub container_id: String,
    pub lines: Vec<DockerLogLine>,
    pub dropped_count: u64,
    pub stream_ended: bool,
    pub end_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerEventRecord {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub container: String,
    pub action: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DockerExportFormat {
    Txt,
    Json,
    Csv,
}

/// Author profile link item shown in Settings -> Author & License.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileLink {
    pub label: String,
    pub url: String,
}

/// Public Author & License metadata served from backend/config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorLicenseInfo {
    pub author_name: String,
    pub email: String,
    pub github_url: String,
    pub linkedin_url: Option<String>,
    pub website_url: Option<String>,
    pub other_profiles: Vec<ProfileLink>,
    pub repository_url: String,
    pub license_id: String,
    pub license_name: String,
    pub copyright_notice: String,
    pub tagline: String,
}

/// Cached IP classification, DNS PTR, ASN, and GeoIP metadata for Firewall & Network explorers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpLookupRecord {
    pub ip: String,
    pub ip_version: u8,
    pub is_private: bool,
    pub scope: String,
    pub rdns: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub cidr: Option<String>,
    pub source: String,
    pub looked_up_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Single time-bucket bar item for Grafana-style Firewall volume histogram.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallHistogramBucket {
    pub timestamp: DateTime<Utc>,
    pub total: u64,
    pub block: u64,
    pub allow: u64,
    pub audit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacetCount {
    pub value: String,
    pub count: u64,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallFacets {
    pub actions: Vec<FacetCount>,
    pub protocols: Vec<FacetCount>,
    pub dest_ports: Vec<FacetCount>,
    pub source_ips: Vec<FacetCount>,
    pub countries: Vec<FacetCount>,
    pub asns: Vec<FacetCount>,
    pub interfaces: Vec<FacetCount>,
    pub tcp_flags: Vec<FacetCount>,
}

/// Complete Grafana-style firewall query result (matched logs, volume histogram, and top field facets).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallQueryResult {
    pub total_matched: u64,
    pub events: Vec<FirewallEvent>,
    pub histogram: Vec<FirewallHistogramBucket>,
    pub facets: FirewallFacets,
    pub normalized_query: String,
    pub query_error: Option<String>,
}

/// ClamAV availability and signature database health.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClamAvStatus {
    pub installed: bool,
    pub clamd_running: bool,
    pub clamscan_path: Option<String>,
    pub freshclam_path: Option<String>,
    pub signature_version: Option<String>,
    pub signature_updated_at: Option<String>,
    pub setup_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressPayload {
    pub run_id: String,
    pub stage: String,
    pub current_path: Option<String>,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub cves_found: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvFinding {
    pub id: String,
    pub run_id: String,
    pub detected_at: DateTime<Utc>,
    pub engine: String,
    pub rule_name: String,
    pub severity: String,
    pub file_path: String,
    pub sha256: Option<String>,
    pub summary: String,
    pub recommendation: String,
    pub fix_command: Option<String>,
    pub quarantined: bool,
    pub quarantine_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveFinding {
    pub id: String,
    pub run_id: String,
    pub detected_at: DateTime<Utc>,
    pub cve_id: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub summary: String,
    pub has_fix: bool,
    pub fix_command: Option<String>,
    pub recommendation: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRunRecord {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub trigger: String,
    pub engine: String,
    pub targets: Vec<String>,
    pub status: String,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub cves_found: u64,
    pub summary: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityOverviewDto {
    pub clamav: ClamAvStatus,
    pub schedule_enabled: bool,
    pub schedule_mode: String,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run: Option<ScanRunRecord>,
    pub recent_runs: Vec<ScanRunRecord>,
    pub av_findings: Vec<AvFinding>,
    pub cve_findings: Vec<CveFinding>,
    pub cve_fixable_count: u64,
    pub cve_critical_count: u64,
}
