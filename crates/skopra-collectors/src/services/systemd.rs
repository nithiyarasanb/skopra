use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use tracing::debug;
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

use skopra_core::validation::validate_systemd_unit;
use skopra_core::{ServiceSnapshot, ServiceUnitCandidate};

const SUGGESTED_UNITS: &[&str] = &[
    "ssh.service",
    "sshd.service",
    "NetworkManager.service",
    "systemd-resolved.service",
    "systemd-journald.service",
    "ufw.service",
    "nftables.service",
    "docker.service",
    "containerd.service",
    "rsyslog.service",
    "cron.service",
    "postgresql.service",
    "mariadb.service",
    "mysql.service",
    "redis-server.service",
    "nginx.service",
    "apache2.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "polkit.service",
    "openvpn3-session-manager.service",
];

#[derive(Debug, Clone)]
struct CpuPrevSample {
    usage_usec: u64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    at: Instant,
}

/// Collects real systemd unit state and cgroup v2 CPU/memory/tasks/IO metrics without synthetic data.
#[derive(Debug, Default)]
pub struct ServiceCollector {
    prev: HashMap<String, CpuPrevSample>,
}

impl ServiceCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets delta baselines after system suspend/resume (`PrepareForSleep`) to prevent spike artifacts.
    pub fn reset_baselines(&mut self) {
        self.prev.clear();
    }

    pub async fn collect_watched(&mut self, units: &[String]) -> Vec<ServiceSnapshot> {
        let mut results = Vec::new();
        let Ok(conn) = Connection::system().await else {
            return results;
        };
        let Ok(mgr) = Proxy::new(
            &conn,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await
        else {
            return results;
        };

        for raw_unit in units {
            let Ok(unit_name) = validate_systemd_unit(raw_unit) else {
                continue;
            };
            let normalized = normalize_service_name(&unit_name);
            if let Some(snap) = self.collect_one(&conn, &mgr, &normalized).await {
                results.push(snap);
            }
        }
        results
    }

    async fn collect_one(
        &mut self,
        conn: &Connection,
        mgr: &Proxy<'_>,
        unit_name: &str,
    ) -> Option<ServiceSnapshot> {
        let now_utc = Utc::now();
        let unit_path: OwnedObjectPath = match mgr.call("LoadUnit", &(unit_name,)).await {
            Ok(p) => p,
            Err(err) => {
                debug!(%unit_name, %err, "LoadUnit failed");
                return None;
            }
        };

        let unit_proxy = Proxy::new(
            conn,
            "org.freedesktop.systemd1",
            unit_path.as_str(),
            "org.freedesktop.systemd1.Unit",
        )
        .await
        .ok()?;
        let active_state: String = unit_proxy
            .get_property("ActiveState")
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let sub_state: String = unit_proxy
            .get_property("SubState")
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let enter_ts_usec: u64 = unit_proxy
            .get_property("ActiveEnterTimestamp")
            .await
            .unwrap_or(0);

        let svc_proxy = Proxy::new(
            conn,
            "org.freedesktop.systemd1",
            unit_path.as_str(),
            "org.freedesktop.systemd1.Service",
        )
        .await
        .ok();

        let (restarts, control_group) = if let Some(sp) = svc_proxy {
            let r: u32 = sp.get_property("NRestarts").await.unwrap_or(0);
            let cg: String = sp.get_property("ControlGroup").await.unwrap_or_default();
            (r, cg)
        } else {
            (0, String::new())
        };

        let uptime_secs = if active_state == "active" && enter_ts_usec > 0 {
            let now_usec = (now_utc.timestamp_micros().max(0)) as u64;
            if now_usec >= enter_ts_usec {
                Some((now_usec - enter_ts_usec) / 1_000_000)
            } else {
                None
            }
        } else {
            None
        };

        let cg_metrics = read_cgroup_v2_metrics(&control_group);
        let now_inst = Instant::now();
        let (cpu_percent, io_read_bps, io_write_bps) = if let Some(ref cgm) = cg_metrics {
            let prev = self.prev.insert(
                unit_name.to_string(),
                CpuPrevSample {
                    usage_usec: cgm.usage_usec.unwrap_or(0),
                    io_read_bytes: cgm.io_read_bytes,
                    io_write_bytes: cgm.io_write_bytes,
                    at: now_inst,
                },
            );
            compute_cgroup_rates(prev.as_ref(), cgm, now_inst)
        } else {
            self.prev.remove(unit_name);
            (None, None, None)
        };

        Some(ServiceSnapshot {
            timestamp: now_utc,
            unit: unit_name.to_string(),
            active_state,
            sub_state,
            cgroup_accounting: cg_metrics.is_some(),
            cpu_percent,
            memory_bytes: cg_metrics.as_ref().and_then(|m| m.memory_bytes),
            tasks: cg_metrics.as_ref().and_then(|m| m.pids_current),
            io_read_bps,
            io_write_bps,
            restarts,
            active_enter_timestamp_usec: if enter_ts_usec > 0 {
                Some(enter_ts_usec)
            } else {
                None
            },
            uptime_secs,
        })
    }
}

/// Discovers loaded `.service` units on systemd D-Bus (`ListUnits`), flagging watched & suggested units.
pub async fn discover_systemd_services(watched: &[String]) -> Vec<ServiceUnitCandidate> {
    let Ok(conn) = Connection::system().await else {
        return Vec::new();
    };
    let Ok(mgr) = Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    else {
        return Vec::new();
    };

    type UnitTuple = (
        String,
        String,
        String,
        String,
        String,
        String,
        OwnedObjectPath,
        u32,
        String,
        OwnedObjectPath,
    );
    let Ok(units): Result<Vec<UnitTuple>, _> = mgr.call("ListUnits", &()).await else {
        return Vec::new();
    };

    let watched_set: HashSet<String> = watched.iter().map(|u| normalize_service_name(u)).collect();
    let suggested_set: HashSet<&str> = SUGGESTED_UNITS.iter().copied().collect();

    let mut list: Vec<ServiceUnitCandidate> = units
        .into_iter()
        .filter(|(name, _, _, _, _, _, _, _, _, _)| name.ends_with(".service"))
        .map(|(name, desc, _, active, sub, _, _, _, _, _)| {
            let is_watched = watched_set.contains(&name);
            let is_suggested = suggested_set.contains(name.as_str());
            ServiceUnitCandidate {
                unit: name,
                description: desc,
                active_state: active,
                sub_state: sub,
                watched: is_watched,
                suggested: is_suggested,
            }
        })
        .collect();

    list.sort_by(|a, b| {
        b.watched
            .cmp(&a.watched)
            .then_with(|| b.suggested.cmp(&a.suggested))
            .then_with(|| a.unit.cmp(&b.unit))
    });
    list
}

/// Auto-seeds important installed Linux server services via systemd D-Bus when `serviceTargets` is empty.
pub async fn auto_seed_important_server_units() -> Vec<String> {
    let Ok(conn) = Connection::system().await else {
        return Vec::new();
    };
    let Ok(mgr) = Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    else {
        return Vec::new();
    };

    type UnitTuple = (
        String,
        String,
        String,
        String,
        String,
        String,
        OwnedObjectPath,
        u32,
        String,
        OwnedObjectPath,
    );
    type UnitFileTuple = (String, String);

    let loaded_raw: Vec<UnitTuple> = mgr.call("ListUnits", &()).await.unwrap_or_default();
    let unit_files_raw: Vec<UnitFileTuple> =
        mgr.call("ListUnitFiles", &()).await.unwrap_or_default();

    let loaded: Vec<(String, String)> = loaded_raw
        .into_iter()
        .map(|(name, _, load, _, _, _, _, _, _, _)| (name, load))
        .collect();
    let unit_files: Vec<(String, String)> = unit_files_raw
        .into_iter()
        .map(|(path, state)| {
            let name = Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (name, state)
        })
        .collect();

    filter_important_server_units(&loaded, &unit_files)
}

/// Filters the curated important server services list to units installed and not masked on this host.
pub fn filter_important_server_units(
    loaded_units: &[(String, String)],
    unit_files: &[(String, String)],
) -> Vec<String> {
    let loaded_map: HashMap<&str, &str> = loaded_units
        .iter()
        .map(|(name, load)| (name.as_str(), load.as_str()))
        .collect();
    let file_map: HashMap<&str, &str> = unit_files
        .iter()
        .map(|(name, state)| (name.as_str(), state.as_str()))
        .collect();

    let mut seeded = Vec::new();
    for &unit in SUGGESTED_UNITS {
        // Avoid duplicating ssh.service and sshd.service alias pair on Debian/Ubuntu.
        if unit == "sshd.service" && seeded.iter().any(|u| u == "ssh.service") {
            continue;
        }
        if unit == "mysql.service" && seeded.iter().any(|u| u == "mariadb.service") {
            continue;
        }
        let is_loaded = loaded_map
            .get(unit)
            .map(|load| *load == "loaded")
            .unwrap_or(false);
        let file_usable = file_map
            .get(unit)
            .map(|st| matches!(*st, "enabled" | "enabled-runtime" | "static" | "indirect"))
            .unwrap_or(false);
        if is_loaded || file_usable {
            seeded.push(unit.to_string());
        }
    }
    seeded
}

fn normalize_service_name(name: &str) -> String {
    let t = name.trim();
    if t.contains('.') {
        t.to_string()
    } else {
        format!("{t}.service")
    }
}

#[derive(Debug, Default)]
struct CgroupRawMetrics {
    usage_usec: Option<u64>,
    memory_bytes: Option<u64>,
    pids_current: Option<u64>,
    io_read_bytes: u64,
    io_write_bytes: u64,
}

fn read_cgroup_v2_metrics(control_group: &str) -> Option<CgroupRawMetrics> {
    let rel = control_group.trim().trim_start_matches('/');
    if rel.is_empty() || rel.contains("..") {
        return None;
    }
    let dir = Path::new("/sys/fs/cgroup").join(rel);
    if !dir.exists() {
        return None;
    }

    let usage_usec = std::fs::read_to_string(dir.join("cpu.stat"))
        .ok()
        .and_then(|s| parse_cpu_stat_usage_usec(&s));
    let memory_bytes = std::fs::read_to_string(dir.join("memory.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let pids_current = std::fs::read_to_string(dir.join("pids.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let (io_read_bytes, io_write_bytes) = std::fs::read_to_string(dir.join("io.stat"))
        .ok()
        .map(|s| parse_io_stat_bytes(&s))
        .unwrap_or((0, 0));

    if usage_usec.is_none() && memory_bytes.is_none() && pids_current.is_none() {
        return None;
    }
    Some(CgroupRawMetrics {
        usage_usec,
        memory_bytes,
        pids_current,
        io_read_bytes,
        io_write_bytes,
    })
}

fn compute_cgroup_rates(
    prev: Option<&CpuPrevSample>,
    curr: &CgroupRawMetrics,
    now: Instant,
) -> (Option<f64>, Option<f64>, Option<f64>) {
    let Some(p) = prev else {
        return (None, None, None);
    };
    let elapsed = now.duration_since(p.at);
    if elapsed < Duration::from_millis(100) {
        return (None, None, None);
    }
    let elapsed_secs = elapsed.as_secs_f64();
    let elapsed_usec = elapsed_secs * 1_000_000.0;

    let cpu_pct = curr.usage_usec.and_then(|u| {
        if u >= p.usage_usec && elapsed_usec > 0.0 {
            Some((((u - p.usage_usec) as f64 / elapsed_usec) * 100.0).clamp(0.0, 10000.0))
        } else {
            None
        }
    });

    let r_bps = if curr.io_read_bytes >= p.io_read_bytes {
        Some((curr.io_read_bytes - p.io_read_bytes) as f64 / elapsed_secs)
    } else {
        None
    };
    let w_bps = if curr.io_write_bytes >= p.io_write_bytes {
        Some((curr.io_write_bytes - p.io_write_bytes) as f64 / elapsed_secs)
    } else {
        None
    };

    (cpu_pct, r_bps, w_bps)
}

pub fn parse_cpu_stat_usage_usec(text: &str) -> Option<u64> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("usage_usec") {
            return parts.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

pub fn parse_io_stat_bytes(text: &str) -> (u64, u64) {
    let mut r_total = 0u64;
    let mut w_total = 0u64;
    for line in text.lines() {
        for tok in line.split_whitespace().skip(1) {
            if let Some(val) = tok.strip_prefix("rbytes=") {
                r_total = r_total.saturating_add(val.parse::<u64>().unwrap_or(0));
            } else if let Some(val) = tok.strip_prefix("wbytes=") {
                w_total = w_total.saturating_add(val.parse::<u64>().unwrap_or(0));
            }
        }
    }
    (r_total, w_total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_cpu_and_io_stat() {
        let cpu = "usage_usec 12345678\nuser_usec 9000000\nsystem_usec 3345678\n";
        assert_eq!(parse_cpu_stat_usage_usec(cpu), Some(12_345_678));

        let io = "8:0 rbytes=4096 wbytes=8192 rios=2 wios=3\n259:0 rbytes=1024 wbytes=2048\n";
        assert_eq!(parse_io_stat_bytes(io), (5120, 10240));
    }

    #[test]
    fn seeds_important_server_units_only_when_installed_and_unmasked() {
        let loaded = vec![
            ("ssh.service".into(), "loaded".into()),
            ("sshd.service".into(), "loaded".into()),
            ("ufw.service".into(), "not-found".into()),
            ("systemd-journald.service".into(), "loaded".into()),
        ];
        let files = vec![
            ("nginx.service".into(), "enabled".into()),
            ("postgresql.service".into(), "disabled".into()),
            ("docker.service".into(), "masked".into()),
            ("cron.service".into(), "static".into()),
        ];
        let seeded = filter_important_server_units(&loaded, &files);
        assert_eq!(
            seeded,
            vec![
                "ssh.service",
                "systemd-journald.service",
                "cron.service",
                "nginx.service",
            ]
        );
    }
}
