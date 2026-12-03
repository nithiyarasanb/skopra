use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{DateTime, Duration, Utc};
use tracing::debug;
use uuid::Uuid;

use skopra_core::{
    AlertRecord, AlertSeverity, AlertState, AlertThresholds, AvFinding, CveFinding, DiskInfo,
    DnsDiagnosticReport, DockerContainerInfo, DockerEventRecord, FirewallIpSummary, JournalEntry,
    NetworkEvent, ScanRunRecord, ServiceSnapshot, SkopraError, SkopraResult, SystemMetricsSnapshot,
};

/// Centralized stateful Alert Engine supporting deduplication, cooldowns,
/// hysteresis auto-resolution, acknowledgement, and manual resolution.
pub struct AlertEngine {
    alerts_by_fingerprint: HashMap<String, AlertRecord>,
    service_restarts: HashMap<String, VecDeque<(DateTime<Utc>, u32)>>,
    docker_restarts: HashMap<String, VecDeque<DateTime<Utc>>>,
    expected_docker_running: HashSet<String>,
}

impl AlertEngine {
    pub fn new(existing: Vec<AlertRecord>) -> Self {
        let mut alerts_by_fingerprint = HashMap::new();
        for alert in existing {
            alerts_by_fingerprint.insert(alert.fingerprint.clone(), alert);
        }
        Self {
            alerts_by_fingerprint,
            service_restarts: HashMap::new(),
            docker_restarts: HashMap::new(),
            expected_docker_running: HashSet::new(),
        }
    }

    pub fn list_alerts(&self) -> Vec<AlertRecord> {
        let mut out: Vec<AlertRecord> = self.alerts_by_fingerprint.values().cloned().collect();
        out.sort_by(|a, b| b.last_triggered_at.cmp(&a.last_triggered_at));
        out
    }

    /// Evaluates CPU, memory, and disk/inode metrics against configured thresholds.
    /// Returns `(changed_alerts, alerts_requiring_desktop_notification)`.
    pub fn evaluate_system(
        &mut self,
        metrics: &SystemMetricsSnapshot,
        disks: &[DiskInfo],
        thresholds: &AlertThresholds,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();
        let cooldown = thresholds.alert_cooldown_secs;

        // CPU overload
        if metrics.cpu_usage_pct >= thresholds.cpu_crit_pct {
            self.trigger(
                "system:cpu",
                "Cpu",
                AlertSeverity::Critical,
                "Critical CPU Overload",
                format!(
                    "CPU utilization reached {:.1}% (critical threshold {:.0}%)",
                    metrics.cpu_usage_pct, thresholds.cpu_crit_pct
                ),
                "system-collector",
                Some(metrics.cpu_usage_pct),
                Some(thresholds.cpu_crit_pct),
                cooldown,
                &mut changed,
                &mut notify,
            );
        } else if metrics.cpu_usage_pct >= thresholds.cpu_warn_pct {
            self.trigger(
                "system:cpu",
                "Cpu",
                AlertSeverity::Warning,
                "High CPU Utilization",
                format!(
                    "CPU utilization at {:.1}% (warning threshold {:.0}%)",
                    metrics.cpu_usage_pct, thresholds.cpu_warn_pct
                ),
                "system-collector",
                Some(metrics.cpu_usage_pct),
                Some(thresholds.cpu_warn_pct),
                cooldown,
                &mut changed,
                &mut notify,
            );
        } else if metrics.cpu_usage_pct < (thresholds.cpu_warn_pct - 5.0).max(0.0) {
            self.auto_resolve("system:cpu", &mut changed);
        }

        // Memory pressure
        if metrics.ram_usage_pct >= thresholds.memory_crit_pct {
            self.trigger(
                "system:memory",
                "Memory",
                AlertSeverity::Critical,
                "Critical Memory Pressure",
                format!(
                    "RAM usage at {:.1}% (critical threshold {:.0}%)",
                    metrics.ram_usage_pct, thresholds.memory_crit_pct
                ),
                "cpu-mem-collector",
                Some(metrics.ram_usage_pct),
                Some(thresholds.memory_crit_pct),
                cooldown,
                &mut changed,
                &mut notify,
            );
        } else if metrics.ram_usage_pct >= thresholds.memory_warn_pct {
            self.trigger(
                "system:memory",
                "Memory",
                AlertSeverity::Warning,
                "Elevated Memory Pressure",
                format!(
                    "RAM usage at {:.1}% (warning threshold {:.0}%)",
                    metrics.ram_usage_pct, thresholds.memory_warn_pct
                ),
                "cpu-mem-collector",
                Some(metrics.ram_usage_pct),
                Some(thresholds.memory_warn_pct),
                cooldown,
                &mut changed,
                &mut notify,
            );
        } else if metrics.ram_usage_pct < (thresholds.memory_warn_pct - 5.0).max(0.0) {
            self.auto_resolve("system:memory", &mut changed);
        }

        // Disk space and inode pressure per mount
        for disk in disks {
            let space_fp = format!("disk:space:{}", disk.mount_point);
            if disk.usage_pct >= thresholds.disk_crit_pct {
                self.trigger(
                    &space_fp,
                    "Disk",
                    AlertSeverity::Critical,
                    format!("Critical Disk Space on {}", disk.mount_point),
                    format!(
                        "Filesystem {} is {:.1}% full (critical {:.0}%)",
                        disk.mount_point, disk.usage_pct, thresholds.disk_crit_pct
                    ),
                    &disk.device,
                    Some(disk.usage_pct),
                    Some(thresholds.disk_crit_pct),
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if disk.usage_pct >= thresholds.disk_warn_pct {
                self.trigger(
                    &space_fp,
                    "Disk",
                    AlertSeverity::Warning,
                    format!("Low Disk Space on {}", disk.mount_point),
                    format!(
                        "Filesystem {} is {:.1}% full (warning {:.0}%)",
                        disk.mount_point, disk.usage_pct, thresholds.disk_warn_pct
                    ),
                    &disk.device,
                    Some(disk.usage_pct),
                    Some(thresholds.disk_warn_pct),
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if disk.usage_pct < (thresholds.disk_warn_pct - 3.0).max(0.0) {
                self.auto_resolve(&space_fp, &mut changed);
            }

            let inode_fp = format!("disk:inode:{}", disk.mount_point);
            if disk.inode_usage_pct >= thresholds.inode_crit_pct {
                self.trigger(
                    &inode_fp,
                    "Inode",
                    AlertSeverity::Critical,
                    format!("Critical Inode Exhaustion on {}", disk.mount_point),
                    format!(
                        "Inodes on {} are {:.1}% used",
                        disk.mount_point, disk.inode_usage_pct
                    ),
                    &disk.device,
                    Some(disk.inode_usage_pct),
                    Some(thresholds.inode_crit_pct),
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if disk.inode_usage_pct >= thresholds.inode_warn_pct {
                self.trigger(
                    &inode_fp,
                    "Inode",
                    AlertSeverity::Warning,
                    format!("High Inode Usage on {}", disk.mount_point),
                    format!(
                        "Inodes on {} are {:.1}% used",
                        disk.mount_point, disk.inode_usage_pct
                    ),
                    &disk.device,
                    Some(disk.inode_usage_pct),
                    Some(thresholds.inode_warn_pct),
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if disk.inode_usage_pct < (thresholds.inode_warn_pct - 3.0).max(0.0) {
                self.auto_resolve(&inode_fp, &mut changed);
            }
        }

        (changed, notify)
    }

    pub fn evaluate_dns(
        &mut self,
        report: &DnsDiagnosticReport,
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();
        let fp = "network:dns";

        if report.dns_healthy {
            self.auto_resolve(fp, &mut changed);
        } else {
            let sev = if !report.internet_reachable {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            self.trigger(
                fp,
                "Dns",
                sev,
                format!("DNS Diagnostic Alert ({:?})", report.suspected_cause),
                report
                    .recommendations
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "DNS resolution probes failed".to_string()),
                report
                    .active_dns_server
                    .as_deref()
                    .unwrap_or("systemd-resolved"),
                None,
                None,
                cooldown_secs,
                &mut changed,
                &mut notify,
            );
        }

        (changed, notify)
    }

    pub fn evaluate_firewall_bursts(
        &mut self,
        summaries: &[FirewallIpSummary],
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();

        for ip_sum in summaries {
            let fp = format!("firewall:burst:{}", ip_sum.source_ip);
            if ip_sum.is_burst {
                self.trigger(
                    &fp,
                    "FirewallBurst",
                    AlertSeverity::Warning,
                    format!("Firewall Blocking Burst from {}", ip_sum.source_ip),
                    format!(
                        "{} blocked attempts from {} (ports: {})",
                        ip_sum.block_count,
                        ip_sum.source_ip,
                        ip_sum
                            .top_dest_ports
                            .iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    &ip_sum.source_ip,
                    Some(ip_sum.block_count as f64),
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            } else {
                self.auto_resolve(&fp, &mut changed);
            }
        }

        (changed, notify)
    }

    pub fn evaluate_network_events(
        &mut self,
        events: &[NetworkEvent],
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();

        for ev in events {
            match ev.event_type.as_str() {
                "WifiDisconnected" => {
                    self.trigger(
                        "network:wifi",
                        "Wifi",
                        AlertSeverity::Warning,
                        "Wi-Fi Disconnected",
                        ev.summary.clone(),
                        ev.interface.as_deref().unwrap_or("wifi"),
                        None,
                        None,
                        cooldown_secs,
                        &mut changed,
                        &mut notify,
                    );
                }
                "WifiConnected" => {
                    self.auto_resolve("network:wifi", &mut changed);
                }
                "VpnDisconnected" | "VpnFailed" => {
                    let sev = if ev.event_type == "VpnFailed" {
                        AlertSeverity::Critical
                    } else {
                        AlertSeverity::Warning
                    };
                    self.trigger(
                        "network:vpn",
                        "Vpn",
                        sev,
                        format!("VPN Alert: {}", ev.summary),
                        ev.details.clone(),
                        ev.interface.as_deref().unwrap_or("vpn"),
                        None,
                        None,
                        cooldown_secs,
                        &mut changed,
                        &mut notify,
                    );
                }
                "VpnConnected" => {
                    self.auto_resolve("network:vpn", &mut changed);
                }
                _ => {}
            }
        }

        (changed, notify)
    }

    pub fn evaluate_journal_batch(
        &mut self,
        entries: &[JournalEntry],
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();

        for entry in entries {
            if entry.category == "Kernel" && entry.priority <= 3 {
                let fp = format!(
                    "journal:kernel:{}",
                    entry.syslog_identifier.as_deref().unwrap_or("kernel")
                );
                self.trigger(
                    &fp,
                    "Kernel",
                    if entry.priority <= 2 {
                        AlertSeverity::Critical
                    } else {
                        AlertSeverity::Warning
                    },
                    "Kernel Error Detected",
                    entry.message.chars().take(240).collect::<String>(),
                    entry.unit.as_deref().unwrap_or("kernel"),
                    None,
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            } else if entry.priority <= 3
                && (entry.message.contains("Failed to start")
                    || entry.message.contains("entered failed state")
                    || entry.message.contains("Main process exited, code=exited, status="))
            {
                let unit_name = entry.unit.as_deref().unwrap_or("systemd-service");
                let fp = format!("journal:service:{unit_name}");
                self.trigger(
                    &fp,
                    "ServiceFailure",
                    AlertSeverity::Critical,
                    format!("Systemd Service Failure: {unit_name}"),
                    entry.message.chars().take(240).collect::<String>(),
                    unit_name,
                    None,
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            }
        }

        (changed, notify)
    }

    pub fn acknowledge(&mut self, id: &str) -> SkopraResult<AlertRecord> {
        let alert = self
            .alerts_by_fingerprint
            .values_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| SkopraError::NotFound(format!("alert '{id}' not found")))?;
        alert.state = AlertState::Acknowledged;
        alert.acknowledged_at = Some(Utc::now());
        Ok(alert.clone())
    }

    pub fn resolve(&mut self, id: &str) -> SkopraResult<AlertRecord> {
        let alert = self
            .alerts_by_fingerprint
            .values_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| SkopraError::NotFound(format!("alert '{id}' not found")))?;
        alert.state = AlertState::Resolved;
        alert.resolved_at = Some(Utc::now());
        Ok(alert.clone())
    }

    /// Evaluates Phase 15 per-unit systemd & cgroup v2 rules.
    pub fn evaluate_services(
        &mut self,
        snaps: &[ServiceSnapshot],
        thresholds: &AlertThresholds,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();
        let cooldown = thresholds.alert_cooldown_secs;
        let now = Utc::now();
        let window_cutoff = now - Duration::minutes(10);

        for snap in snaps {
            let state_fp = format!("service:state:{}", snap.unit);
            if snap.active_state == "failed" || snap.active_state == "inactive" {
                self.trigger(
                    &state_fp,
                    "Service",
                    AlertSeverity::Critical,
                    format!("Service {}: {}", snap.unit, snap.active_state),
                    format!(
                        "Watched unit '{}' is in state {}/{}",
                        snap.unit, snap.active_state, snap.sub_state
                    ),
                    &snap.unit,
                    None,
                    None,
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if snap.active_state == "active" {
                self.auto_resolve(&state_fp, &mut changed);
            }

            // Track restart delta inside 10-minute window
            let win = self
                .service_restarts
                .entry(snap.unit.clone())
                .or_default();
            win.push_back((snap.timestamp, snap.restarts));
            while let Some((ts, _)) = win.front() {
                if *ts < window_cutoff {
                    win.pop_front();
                } else {
                    break;
                }
            }
            let delta_restarts = match (win.front(), win.back()) {
                (Some((_, first_r)), Some((_, last_r))) => last_r.saturating_sub(*first_r),
                _ => 0,
            };
            let restart_fp = format!("service:restarts:{}", snap.unit);
            if delta_restarts >= 3 {
                self.trigger(
                    &restart_fp,
                    "Service",
                    AlertSeverity::Critical,
                    format!("Service Restart Loop: {}", snap.unit),
                    format!(
                        "Unit '{}' restarted {} times in 10 minutes",
                        snap.unit, delta_restarts
                    ),
                    &snap.unit,
                    Some(delta_restarts as f64),
                    Some(3.0),
                    cooldown,
                    &mut changed,
                    &mut notify,
                );
            } else if delta_restarts == 0 {
                self.auto_resolve(&restart_fp, &mut changed);
            }

            if let Some(cpu) = snap.cpu_percent {
                let cpu_fp = format!("service:cpu:{}", snap.unit);
                if cpu >= thresholds.cpu_crit_pct {
                    self.trigger(
                        &cpu_fp,
                        "Service",
                        AlertSeverity::Critical,
                        format!("Service High CPU: {}", snap.unit),
                        format!("Unit '{}' using {:.1}% CPU", snap.unit, cpu),
                        &snap.unit,
                        Some(cpu),
                        Some(thresholds.cpu_crit_pct),
                        cooldown,
                        &mut changed,
                        &mut notify,
                    );
                } else if cpu >= thresholds.cpu_warn_pct {
                    self.trigger(
                        &cpu_fp,
                        "Service",
                        AlertSeverity::Warning,
                        format!("Service Elevated CPU: {}", snap.unit),
                        format!("Unit '{}' using {:.1}% CPU", snap.unit, cpu),
                        &snap.unit,
                        Some(cpu),
                        Some(thresholds.cpu_warn_pct),
                        cooldown,
                        &mut changed,
                        &mut notify,
                    );
                } else if cpu < (thresholds.cpu_warn_pct - 5.0).max(0.0) {
                    self.auto_resolve(&cpu_fp, &mut changed);
                }
            }

            if let Some(mem_bytes) = snap.memory_bytes {
                let mem_fp = format!("service:mem:{}", snap.unit);
                let mem_mib = mem_bytes as f64 / (1024.0 * 1024.0);
                if mem_mib >= 4096.0 {
                    self.trigger(
                        &mem_fp,
                        "Service",
                        AlertSeverity::Critical,
                        format!("Service High Memory: {}", snap.unit),
                        format!("Unit '{}' consuming {:.0} MiB", snap.unit, mem_mib),
                        &snap.unit,
                        Some(mem_mib),
                        Some(4096.0),
                        cooldown,
                        &mut changed,
                        &mut notify,
                    );
                } else if mem_mib < 3584.0 {
                    self.auto_resolve(&mem_fp, &mut changed);
                }
            }
        }

        (changed, notify)
    }

    /// Evaluates Phase 13 OpenVPN3 connect outcome transitions cleanly.
    pub fn evaluate_vpn_outcome(
        &mut self,
        profile: &str,
        outcome: &str,
        detail: Option<&str>,
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();
        let fp = format!("vpn:connect:{profile}");
        match outcome {
            "error" | "timeout" => {
                self.trigger(
                    &fp,
                    "Vpn",
                    AlertSeverity::Warning,
                    format!("VPN Connection Failed: {profile}"),
                    detail.unwrap_or("OpenVPN3 connection attempt failed or timed out."),
                    profile,
                    None,
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            }
            "ok" => {
                self.auto_resolve(&fp, &mut changed);
            }
            _ => {}
        }
        (changed, notify)
    }

    /// Evaluates Phase 18 container health, non-zero exit, OOMKilled, restart loops, and missing containers.
    pub fn evaluate_docker(
        &mut self,
        containers: &[DockerContainerInfo],
        events: &[DockerEventRecord],
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();
        let now = Utc::now();
        let restart_cutoff = now - Duration::minutes(10);

        for ev in events {
            let act = ev.action.as_str();
            if act == "oom" {
                let fp = format!("docker:oom:{}", ev.container);
                self.trigger(
                    &fp,
                    "Docker",
                    AlertSeverity::Critical,
                    format!("Container OOMKilled: {}", ev.container),
                    format!("Docker container '{}' terminated out-of-memory", ev.container),
                    &ev.container,
                    None,
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            } else if act == "die" {
                let code = ev
                    .detail
                    .as_deref()
                    .and_then(|d| d.strip_prefix("exitCode="))
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                if code != 0 {
                    let fp = format!("docker:exit:{}", ev.container);
                    self.trigger(
                        &fp,
                        "Docker",
                        AlertSeverity::Critical,
                        format!("{} exited (code {})", ev.container, code),
                        format!("Exit code {} at {}", code, ev.timestamp.format("%H:%M:%S")),
                        &ev.container,
                        Some(code as f64),
                        Some(0.0),
                        cooldown_secs,
                        &mut changed,
                        &mut notify,
                    );
                }
            }
            if act == "restart" || act == "die" {
                let loop_count = {
                    let win = self
                        .docker_restarts
                        .entry(ev.container.clone())
                        .or_default();
                    win.push_back(ev.timestamp);
                    while let Some(&ts) = win.front() {
                        if ts < restart_cutoff {
                            win.pop_front();
                        } else {
                            break;
                        }
                    }
                    win.len()
                };
                if loop_count >= 3 {
                    let fp = format!("docker:restart_loop:{}", ev.container);
                    self.trigger(
                        &fp,
                        "Docker",
                        AlertSeverity::Critical,
                        format!("Container Restart Loop: {}", ev.container),
                        format!(
                            "Container '{}' died/restarted {} times within 10 minutes",
                            ev.container,
                            loop_count
                        ),
                        &ev.container,
                        Some(loop_count as f64),
                        Some(3.0),
                        cooldown_secs,
                        &mut changed,
                        &mut notify,
                    );
                }
            } else if act == "start" {
                self.auto_resolve(&format!("docker:exit:{}", ev.container), &mut changed);
                self.auto_resolve(&format!("docker:oom:{}", ev.container), &mut changed);
                self.auto_resolve(&format!("docker:missing:{}", ev.container), &mut changed);
            }
        }

        let seen_names: HashSet<String> = containers.iter().map(|c| c.name.clone()).collect();
        for c in containers {
            if c.state.eq_ignore_ascii_case("running") {
                self.expected_docker_running.insert(c.name.clone());
                self.auto_resolve(&format!("docker:missing:{}", c.name), &mut changed);
            }
            let health_fp = format!("docker:health:{}", c.name);
            if c.health.as_deref() == Some("unhealthy") {
                self.trigger(
                    &health_fp,
                    "Docker",
                    AlertSeverity::Warning,
                    format!("Container Unhealthy: {}", c.name),
                    format!("Container '{}' reported unhealthy status ({})", c.name, c.status),
                    &c.name,
                    None,
                    None,
                    cooldown_secs,
                    &mut changed,
                    &mut notify,
                );
            } else if c.health.as_deref() == Some("healthy") {
                self.auto_resolve(&health_fp, &mut changed);
            }
        }

        // Flag missing previously-running containers
        let missing: Vec<String> = self
            .expected_docker_running
            .iter()
            .filter(|name| !seen_names.contains(*name))
            .cloned()
            .collect();
        for name in missing {
            let fp = format!("docker:missing:{name}");
            self.trigger(
                &fp,
                "Docker",
                AlertSeverity::Critical,
                format!("Missing Running Container: {name}"),
                format!("Previously running container '{name}' disappeared from inventory"),
                &name,
                None,
                None,
                cooldown_secs,
                &mut changed,
                &mut notify,
            );
        }

        (changed, notify)
    }

    /// Evaluates Antivirus findings and actionable CVE updates after a security scan.
    pub fn evaluate_security_scan(
        &mut self,
        run: &ScanRunRecord,
        av: &[AvFinding],
        cves: &[CveFinding],
        cooldown_secs: u64,
    ) -> (Vec<AlertRecord>, Vec<AlertRecord>) {
        let mut changed = Vec::new();
        let mut notify = Vec::new();

        let active_threats: Vec<&AvFinding> = av.iter().filter(|f| !f.quarantined).collect();
        if !active_threats.is_empty() {
            let critical = active_threats
                .iter()
                .any(|f| f.severity.eq_ignore_ascii_case("critical"));
            let sev = if critical {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let first = active_threats[0];
            self.trigger(
                "security:av:threats",
                "Security",
                sev,
                format!("{} malware/heuristic threat(s) detected", active_threats.len()),
                format!(
                    "{} matched `{}` at {} ({}). Open Security → Antivirus to quarantine.",
                    first.engine, first.rule_name, first.file_path, run.engine
                ),
                &first.file_path,
                Some(active_threats.len() as f64),
                Some(0.0),
                cooldown_secs,
                &mut changed,
                &mut notify,
            );
        } else {
            self.auto_resolve("security:av:threats", &mut changed);
        }

        let fixable_high: Vec<&CveFinding> = cves
            .iter()
            .filter(|c| c.has_fix && matches!(c.severity.as_str(), "critical" | "high"))
            .collect();
        if !fixable_high.is_empty() {
            let has_crit = fixable_high.iter().any(|c| c.severity == "critical");
            let sev = if has_crit {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let sample = fixable_high[0];
            self.trigger(
                "security:cve:fixable",
                "Security",
                sev,
                format!("{} critical/high package CVE fix(es) available", fixable_high.len()),
                format!(
                    "{} ({}) has {} ({}). Run `{}` to remediate.",
                    sample.package_name,
                    sample.installed_version,
                    sample.cve_id,
                    sample.fixed_version.as_deref().unwrap_or("security update"),
                    sample
                        .fix_command
                        .as_deref()
                        .unwrap_or("sudo apt-get update && sudo apt-get upgrade")
                ),
                &sample.package_name,
                Some(fixable_high.len() as f64),
                Some(0.0),
                cooldown_secs,
                &mut changed,
                &mut notify,
            );
        } else {
            self.auto_resolve("security:cve:fixable", &mut changed);
        }

        (changed, notify)
    }

    #[allow(clippy::too_many_arguments)]
    fn trigger(
        &mut self,
        fingerprint: &str,
        category: &str,
        severity: AlertSeverity,
        title: impl Into<String>,
        message: impl Into<String>,
        source: &str,
        metric_value: Option<f64>,
        threshold_value: Option<f64>,
        cooldown_secs: u64,
        changed: &mut Vec<AlertRecord>,
        notify: &mut Vec<AlertRecord>,
    ) {
        let now = Utc::now();
        let title = title.into();
        let message = message.into();

        if let Some(existing) = self.alerts_by_fingerprint.get_mut(fingerprint) {
            let cooldown_elapsed = existing
                .cooldown_until
                .map(|c| now >= c)
                .unwrap_or(true);
            let escalated = severity > existing.severity;
            let was_resolved = existing.state == AlertState::Resolved;

            existing.severity = severity;
            existing.title = title;
            existing.message = message;
            existing.metric_value = metric_value;
            existing.threshold_value = threshold_value;
            existing.last_triggered_at = now;
            existing.occurrence_count = existing.occurrence_count.saturating_add(1);

            if was_resolved || escalated {
                existing.state = AlertState::Active;
                existing.resolved_at = None;
            }

            let should_notify = (was_resolved || escalated || cooldown_elapsed)
                && existing.state == AlertState::Active;
            if should_notify {
                existing.cooldown_until = Some(now + Duration::seconds(cooldown_secs as i64));
                existing.notified = true;
                notify.push(existing.clone());
            }
            changed.push(existing.clone());
        } else {
            let record = AlertRecord {
                id: Uuid::new_v4().to_string(),
                fingerprint: fingerprint.to_string(),
                category: category.to_string(),
                severity,
                state: AlertState::Active,
                title,
                message,
                source: source.to_string(),
                metric_value,
                threshold_value,
                first_triggered_at: now,
                last_triggered_at: now,
                occurrence_count: 1,
                acknowledged_at: None,
                resolved_at: None,
                cooldown_until: Some(now + Duration::seconds(cooldown_secs as i64)),
                notified: true,
            };
            debug!(fingerprint, "triggered new alert");
            notify.push(record.clone());
            changed.push(record.clone());
            self.alerts_by_fingerprint
                .insert(fingerprint.to_string(), record);
        }
    }

    fn auto_resolve(&mut self, fingerprint: &str, changed: &mut Vec<AlertRecord>) {
        if let Some(existing) = self.alerts_by_fingerprint.get_mut(fingerprint) {
            if existing.state != AlertState::Resolved {
                existing.state = AlertState::Resolved;
                existing.resolved_at = Some(Utc::now());
                changed.push(existing.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skopra_core::AlertThresholds;

    #[test]
    fn deduplicates_respects_cooldown_and_auto_resolves() {
        let mut engine = AlertEngine::new(Vec::new());
        let thresholds = AlertThresholds::default();

        let high = SystemMetricsSnapshot {
            timestamp: Utc::now(),
            uptime_secs: 100,
            cpu_usage_pct: 96.0,
            cpu_per_core_pct: vec![96.0],
            cpu_temp_celsius: None,
            load_avg_1m: 4.0,
            load_avg_5m: 3.0,
            load_avg_15m: 2.0,
            ram_total_bytes: 1000,
            ram_used_bytes: 500,
            ram_available_bytes: 500,
            ram_usage_pct: 50.0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            swap_usage_pct: 0.0,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 0.0,
            process_count: 10,
            battery: None,
        };

        let (changed1, notify1) = engine.evaluate_system(&high, &[], &thresholds);
        assert_eq!(changed1.len(), 1);
        assert_eq!(notify1.len(), 1);
        assert_eq!(changed1[0].severity, AlertSeverity::Critical);

        // Second evaluation inside cooldown deduplicates without re-notifying.
        let (changed2, notify2) = engine.evaluate_system(&high, &[], &thresholds);
        assert_eq!(changed2[0].occurrence_count, 2);
        assert!(notify2.is_empty());

        // Recovery auto-resolves.
        let mut normal = high.clone();
        normal.cpu_usage_pct = 20.0;
        let (changed3, _) = engine.evaluate_system(&normal, &[], &thresholds);
        assert_eq!(changed3[0].state, AlertState::Resolved);
    }
}
