use std::collections::BTreeMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::warn;

use crate::error::{SkopraError, SkopraResult};

/// Declarative identifier for every toggleable application capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FeatureId {
    FirewallMonitor,
    DnsDiagnostics,
    JournalViewer,
    VpnManager,
    ServiceMonitoring,
    SecurityScanner,
    Dashboards,
    DockerLogs,
}

impl FeatureId {
    pub const ALL: [FeatureId; 8] = [
        FeatureId::FirewallMonitor,
        FeatureId::DnsDiagnostics,
        FeatureId::JournalViewer,
        FeatureId::VpnManager,
        FeatureId::ServiceMonitoring,
        FeatureId::SecurityScanner,
        FeatureId::Dashboards,
        FeatureId::DockerLogs,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FirewallMonitor => "firewallMonitor",
            Self::DnsDiagnostics => "dnsDiagnostics",
            Self::JournalViewer => "journalViewer",
            Self::VpnManager => "vpnManager",
            Self::ServiceMonitoring => "serviceMonitoring",
            Self::SecurityScanner => "securityScanner",
            Self::Dashboards => "dashboards",
            Self::DockerLogs => "dockerLogs",
        }
    }

    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim() {
            "firewallMonitor" => Some(Self::FirewallMonitor),
            "dnsDiagnostics" => Some(Self::DnsDiagnostics),
            "journalViewer" => Some(Self::JournalViewer),
            "vpnManager" => Some(Self::VpnManager),
            "serviceMonitoring" => Some(Self::ServiceMonitoring),
            "securityScanner" => Some(Self::SecurityScanner),
            "dashboards" => Some(Self::Dashboards),
            "dockerLogs" => Some(Self::DockerLogs),
            _ => None,
        }
    }
}

/// Static declarative metadata for a toggleable capability.
#[derive(Debug, Clone, Copy)]
pub struct FeatureDef {
    pub id: FeatureId,
    pub label: &'static str,
    pub description: &'static str,
    pub default_enabled: bool,
    pub requires: Option<&'static str>,
    pub resource_note: &'static str,
}

/// Single authoritative registry for feature flags, defaults, labels, and requirements.
pub static FEATURES: &[FeatureDef] = &[
    FeatureDef {
        id: FeatureId::FirewallMonitor,
        label: "Firewall monitor",
        description: "UFW / netfilter events, IP grouping, and blocking burst alerts",
        default_enabled: true,
        requires: Some("Read permission on /var/log/ufw.log (e.g. 'adm' group)"),
        resource_note: "Low: incremental file tail every 3s",
    },
    FeatureDef {
        id: FeatureId::DnsDiagnostics,
        label: "DNS diagnostics",
        description: "RFC 1035 DNS resolution probes and VPN DNS shift analysis",
        default_enabled: true,
        requires: None,
        resource_note: "Negligible: periodic UDP probes every 30s",
    },
    FeatureDef {
        id: FeatureId::JournalViewer,
        label: "Journal logs",
        description: "Cursor-based systemd-journald streaming, correlation, and export",
        default_enabled: true,
        requires: Some("Read access to journal ('systemd-journal' group)"),
        resource_note: "Low: streams recent cursor batches without storing logs",
    },
    FeatureDef {
        id: FeatureId::VpnManager,
        label: "VPN manager",
        description: "OpenVPN3 Connect, Disconnect, Cancel controls and VPN action history",
        default_enabled: false,
        requires: Some("OpenVPN3 session D-Bus service"),
        resource_note: "Negligible: D-Bus status watcher active only while enabled",
    },
    FeatureDef {
        id: FeatureId::ServiceMonitoring,
        label: "Service monitoring",
        description: "Monitors critical Linux server daemons, cgroup v2 CPU/memory/IO, and service alerts",
        default_enabled: true,
        requires: Some("systemd D-Bus & cgroup v2 accounting"),
        resource_note: "Low: polls configured systemd server watchlist every 5s",
    },
    FeatureDef {
        id: FeatureId::SecurityScanner,
        label: "Security (AV & CVE)",
        description: "ClamAV + native heuristic malware scanner, scheduled scans, and CVE fix recommendations",
        default_enabled: true,
        requires: Some("Optional clamav/freshclam for ClamAV signatures; native & apt/OSV engine built-in"),
        resource_note: "Idle between manual or scheduled scans",
    },
    FeatureDef {
        id: FeatureId::Dashboards,
        label: "Dashboards",
        description: "Grafana-style panel grid, metric catalog, variables, and query_metrics UI",
        default_enabled: false,
        requires: None,
        resource_note: "Zero background collector overhead; queries SQLite on open",
    },
    FeatureDef {
        id: FeatureId::DockerLogs,
        label: "Docker logs",
        description: "Read-only container list, health metrics, events, and live filtered log streams",
        default_enabled: false,
        requires: Some("Read access to Docker Unix socket (docker group or rootless)"),
        resource_note: "Low-medium when streaming logs (capped at 3 concurrent streams)",
    },
];

pub fn feature_def(id: FeatureId) -> &'static FeatureDef {
    FEATURES
        .iter()
        .find(|def| def.id == id)
        .expect("all FeatureId variants must exist in FEATURES registry")
}

/// Serializable state of a single feature exposed over IPC (`get_features`, `telemetry://features`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeatureStateDto {
    pub id: FeatureId,
    pub label: String,
    pub description: String,
    pub default_enabled: bool,
    pub enabled: bool,
    pub requires: Option<String>,
    pub resource_note: String,
}

/// Builds a normalized map initialized with registry defaults.
pub fn default_feature_map() -> BTreeMap<String, bool> {
    FEATURES
        .iter()
        .map(|f| (f.id.as_str().to_string(), f.default_enabled))
        .collect()
}

/// Normalizes persisted feature maps, falling back to registry defaults for missing keys and logging unknown keys once.
pub fn normalize_feature_map(raw: &BTreeMap<String, bool>) -> BTreeMap<String, bool> {
    let mut normalized = default_feature_map();
    for (k, v) in raw {
        if let Some(id) = FeatureId::from_str_id(k) {
            normalized.insert(id.as_str().to_string(), *v);
        } else {
            warn!(feature_key = %k, "unknown feature flag key in config; ignoring and using registry defaults");
        }
    }
    normalized
}

/// Thread-safe feature state manager with change subscription for the CollectorSupervisor.
pub struct FeatureManager {
    state: RwLock<BTreeMap<String, bool>>,
    tx: watch::Sender<BTreeMap<String, bool>>,
}

impl FeatureManager {
    pub fn new(initial: &BTreeMap<String, bool>) -> Self {
        let normalized = normalize_feature_map(initial);
        let (tx, _) = watch::channel(normalized.clone());
        Self {
            state: RwLock::new(normalized),
            tx,
        }
    }

    pub fn is_enabled(&self, id: FeatureId) -> bool {
        let guard = self.state.read().expect("feature state lock poisoned");
        guard
            .get(id.as_str())
            .copied()
            .unwrap_or_else(|| feature_def(id).default_enabled)
    }

    pub fn require_feature(&self, id: FeatureId) -> SkopraResult<()> {
        if self.is_enabled(id) {
            Ok(())
        } else {
            Err(SkopraError::FeatureDisabled {
                feature: id.as_str().to_string(),
            })
        }
    }

    pub fn snapshot_map(&self) -> BTreeMap<String, bool> {
        self.state.read().expect("feature state lock poisoned").clone()
    }

    pub fn snapshot_dtos(&self) -> Vec<FeatureStateDto> {
        let guard = self.state.read().expect("feature state lock poisoned");
        FEATURES
            .iter()
            .map(|def| {
                let enabled = guard
                    .get(def.id.as_str())
                    .copied()
                    .unwrap_or(def.default_enabled);
                FeatureStateDto {
                    id: def.id,
                    label: def.label.to_string(),
                    description: def.description.to_string(),
                    default_enabled: def.default_enabled,
                    enabled,
                    requires: def.requires.map(str::to_string),
                    resource_note: def.resource_note.to_string(),
                }
            })
            .collect()
    }

    pub fn set_enabled(&self, id: FeatureId, enabled: bool) -> Vec<FeatureStateDto> {
        let updated = {
            let mut guard = self.state.write().expect("feature state lock poisoned");
            guard.insert(id.as_str().to_string(), enabled);
            guard.clone()
        };
        let _ = self.tx.send(updated);
        self.snapshot_dtos()
    }

    pub fn replace_all(&self, map: &BTreeMap<String, bool>) -> Vec<FeatureStateDto> {
        let normalized = normalize_feature_map(map);
        {
            let mut guard = self.state.write().expect("feature state lock poisoned");
            *guard = normalized.clone();
        }
        let _ = self.tx.send(normalized);
        self.snapshot_dtos()
    }

    pub fn subscribe(&self) -> watch::Receiver<BTreeMap<String, bool>> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_defaults_keep_existing_on_and_new_off() {
        let mgr = FeatureManager::new(&BTreeMap::new());
        assert!(mgr.is_enabled(FeatureId::FirewallMonitor));
        assert!(mgr.is_enabled(FeatureId::DnsDiagnostics));
        assert!(mgr.is_enabled(FeatureId::JournalViewer));
        assert!(mgr.is_enabled(FeatureId::ServiceMonitoring));
        assert!(mgr.is_enabled(FeatureId::SecurityScanner));

        assert!(!mgr.is_enabled(FeatureId::VpnManager));
        assert!(!mgr.is_enabled(FeatureId::Dashboards));
        assert!(!mgr.is_enabled(FeatureId::DockerLogs));

        assert!(mgr.require_feature(FeatureId::FirewallMonitor).is_ok());
        assert!(matches!(
            mgr.require_feature(FeatureId::DockerLogs),
            Err(SkopraError::FeatureDisabled { .. })
        ));
    }

    #[test]
    fn unknown_feature_keys_fall_back_safely() {
        let mut raw = BTreeMap::new();
        raw.insert("nonExistentFlag".to_string(), true);
        raw.insert("dockerLogs".to_string(), true);
        let normalized = normalize_feature_map(&raw);
        assert!(!normalized.contains_key("nonExistentFlag"));
        assert_eq!(normalized.get("dockerLogs"), Some(&true));
        assert_eq!(normalized.get("vpnManager"), Some(&false));
    }
}
