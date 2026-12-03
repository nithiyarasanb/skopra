use std::collections::BTreeMap;

use skopra_core::{FeatureId, FeatureManager, MetricCatalogEntry};

#[derive(Debug, Clone, Copy)]
pub struct MetricSpec {
    pub name: &'static str,
    pub unit: &'static str,
    pub description: &'static str,
    pub source_feature: Option<FeatureId>,
    pub label_keys: &'static [&'static str],
}

/// Declarative authoritative catalog of all queryable metrics (single source for catalog, storage, and UI pickers).
pub static METRIC_CATALOG: &[MetricSpec] = &[
    MetricSpec {
        name: "system_cpu_percent",
        unit: "%",
        description: "Aggregate host CPU utilization percentage",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "system_cpu_temp_celsius",
        unit: "C",
        description: "Host CPU package thermal sensor reading",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "system_memory_percent",
        unit: "%",
        description: "Host RAM utilization percentage",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "system_swap_percent",
        unit: "%",
        description: "Host swap utilization percentage",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "system_load_1m",
        unit: "load",
        description: "1-minute system load average",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "net_rx_bytes_per_sec",
        unit: "B/s",
        description: "Host aggregate network receive throughput",
        source_feature: None,
        label_keys: &["host", "iface"],
    },
    MetricSpec {
        name: "net_tx_bytes_per_sec",
        unit: "B/s",
        description: "Host aggregate network transmit throughput",
        source_feature: None,
        label_keys: &["host", "iface"],
    },
    MetricSpec {
        name: "disk_read_bytes_per_sec",
        unit: "B/s",
        description: "Host block storage read throughput",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "disk_write_bytes_per_sec",
        unit: "B/s",
        description: "Host block storage write throughput",
        source_feature: None,
        label_keys: &["host"],
    },
    MetricSpec {
        name: "service_cpu_percent",
        unit: "%",
        description: "Systemd unit cgroup v2 CPU utilization",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_memory_bytes",
        unit: "bytes",
        description: "Systemd unit cgroup v2 resident/current memory",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_tasks",
        unit: "count",
        description: "Systemd unit cgroup v2 current PID/thread count",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_io_read_bps",
        unit: "B/s",
        description: "Systemd unit cgroup v2 disk read rate",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_io_write_bps",
        unit: "B/s",
        description: "Systemd unit cgroup v2 disk write rate",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_restarts",
        unit: "count",
        description: "Cumulative systemd unit restart count",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "service_state",
        unit: "state",
        description: "Systemd unit state (1=active, 0=inactive, -1=failed)",
        source_feature: Some(FeatureId::ServiceMonitoring),
        label_keys: &["service"],
    },
    MetricSpec {
        name: "firewall_blocked_events",
        unit: "events",
        description: "UFW / netfilter blocked packet events",
        source_feature: Some(FeatureId::FirewallMonitor),
        label_keys: &["source_ip", "proto", "dpt", "country"],
    },
    MetricSpec {
        name: "firewall_allowed_events",
        unit: "events",
        description: "UFW / netfilter allowed packet events",
        source_feature: Some(FeatureId::FirewallMonitor),
        label_keys: &["source_ip", "proto", "dpt"],
    },
    MetricSpec {
        name: "firewall_total_events",
        unit: "events",
        description: "All captured UFW / kernel netfilter firewall events",
        source_feature: Some(FeatureId::FirewallMonitor),
        label_keys: &["action", "proto"],
    },
    MetricSpec {
        name: "security_av_threats",
        unit: "findings",
        description: "Unquarantined malware / suspicious threat findings from AV scans",
        source_feature: Some(FeatureId::SecurityScanner),
        label_keys: &["engine", "severity"],
    },
    MetricSpec {
        name: "security_cve_fixable",
        unit: "packages",
        description: "Installed packages with known CVEs or security upgrades available",
        source_feature: Some(FeatureId::SecurityScanner),
        label_keys: &["severity", "package"],
    },
    MetricSpec {
        name: "dns_healthy",
        unit: "state",
        description: "DNS resolver health (1=healthy, 0=unhealthy)",
        source_feature: Some(FeatureId::DnsDiagnostics),
        label_keys: &["resolver"],
    },
    MetricSpec {
        name: "vpn_connected",
        unit: "state",
        description: "OpenVPN3 tunnel connectivity (1=connected, 0=disconnected)",
        source_feature: Some(FeatureId::VpnManager),
        label_keys: &["profile"],
    },
    MetricSpec {
        name: "docker_container_cpu_percent",
        unit: "%",
        description: "Docker container CPU utilization percentage",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
    MetricSpec {
        name: "docker_container_memory_bytes",
        unit: "bytes",
        description: "Docker container current memory usage",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
    MetricSpec {
        name: "docker_container_net_rx_bps",
        unit: "B/s",
        description: "Docker container network receive rate",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
    MetricSpec {
        name: "docker_container_net_tx_bps",
        unit: "B/s",
        description: "Docker container network transmit rate",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
    MetricSpec {
        name: "docker_container_restarts",
        unit: "count",
        description: "Docker container restart counter",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
    MetricSpec {
        name: "docker_container_state",
        unit: "state",
        description: "Docker container state (1=running, 0=exited)",
        source_feature: Some(FeatureId::DockerLogs),
        label_keys: &["container"],
    },
];

/// Returns only metrics whose owning feature is enabled, enriched with live label value hints.
pub fn build_metric_catalog(
    features: &FeatureManager,
    host: &str,
    services: &[String],
    ifaces: &[String],
    vpn_profiles: &[String],
    containers: &[String],
) -> Vec<MetricCatalogEntry> {
    let mut known: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    known.insert("host", vec![host.to_string()]);
    known.insert("service", services.to_vec());
    known.insert("iface", ifaces.to_vec());
    known.insert("profile", vpn_profiles.to_vec());
    known.insert("container", containers.to_vec());

    METRIC_CATALOG
        .iter()
        .filter(|spec| {
            spec.source_feature
                .map(|fid| features.is_enabled(fid))
                .unwrap_or(true)
        })
        .map(|spec| {
            let mut label_map = BTreeMap::new();
            for key in spec.label_keys {
                if let Some(vals) = known.get(key) {
                    label_map.insert((*key).to_string(), vals.clone());
                }
            }
            MetricCatalogEntry {
                name: spec.name.to_string(),
                unit: spec.unit.to_string(),
                description: spec.description.to_string(),
                source_feature: spec.source_feature.map(|f| f.as_str().to_string()),
                label_keys: spec.label_keys.iter().map(|k| (*k).to_string()).collect(),
                known_labels: label_map,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use skopra_core::validation::{validate_label_key, validate_metric_name};
    use std::collections::HashSet;

    #[test]
    fn catalog_names_unique_valid_and_respects_feature_gates() {
        let mut seen = HashSet::new();
        for spec in METRIC_CATALOG {
            assert!(
                validate_metric_name(spec.name).is_ok(),
                "invalid metric name {}",
                spec.name
            );
            assert!(seen.insert(spec.name), "duplicate metric {}", spec.name);
            for k in spec.label_keys {
                assert!(validate_label_key(k).is_ok(), "invalid label key {k}");
            }
        }

        let mgr = FeatureManager::new(&BTreeMap::new());
        let catalog = build_metric_catalog(&mgr, "host1", &[], &[], &[], &[]);
        assert!(catalog.iter().any(|m| m.name == "system_cpu_percent"));
        assert!(!catalog.iter().any(|m| m.name == "docker_container_cpu_percent"));
        assert!(catalog.iter().any(|m| m.name == "service_cpu_percent"));
        assert!(catalog.iter().any(|m| m.name == "security_av_threats"));

        mgr.set_enabled(FeatureId::DockerLogs, true);
        let updated = build_metric_catalog(&mgr, "host1", &[], &[], &[], &["nginx".into()]);
        assert!(updated.iter().any(|m| m.name == "docker_container_cpu_percent"));
    }
}
