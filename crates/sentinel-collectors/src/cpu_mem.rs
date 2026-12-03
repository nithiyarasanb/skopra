use std::collections::HashMap;
use std::fs;
use std::path::Path;

use chrono::Utc;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, Users};
use tracing::debug;

use sentinel_core::{ProcessInfo, SystemMetricsSnapshot};

use crate::system::collect_battery_status;

/// Reusable CPU, memory, thermal, and process collector keeping overhead minimal.
pub struct CpuMemCollector {
    sys: System,
    users: Users,
    uid_cache: HashMap<u32, String>,
}

impl CpuMemCollector {
    pub fn new() -> Self {
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything())
                .with_processes(ProcessRefreshKind::nothing().with_cpu().with_memory().with_disk_usage().with_user(sysinfo::UpdateKind::OnlyIfNotSet).with_cmd(sysinfo::UpdateKind::OnlyIfNotSet)),
        );
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let users = Users::new_with_refreshed_list();
        Self {
            sys,
            users,
            uid_cache: load_passwd_uids(),
        }
    }

    pub fn system_ref(&self) -> &System {
        &self.sys
    }

    /// Refreshes CPU/memory/processes and returns snapshot + top N processes sorted by CPU+RSS.
    pub fn collect(
        &mut self,
        rx_bytes_per_sec: f64,
        tx_bytes_per_sec: f64,
        disk_read_bytes_per_sec: f64,
        disk_write_bytes_per_sec: f64,
        top_n: usize,
    ) -> (SystemMetricsSnapshot, Vec<ProcessInfo>) {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_user(sysinfo::UpdateKind::OnlyIfNotSet)
                .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
        );

        let cpu_usage_pct = self.sys.global_cpu_usage() as f64;
        let cpu_per_core_pct: Vec<f64> = self.sys.cpus().iter().map(|c| c.cpu_usage() as f64).collect();
        let cpu_temp_celsius = read_cpu_temperature_celsius();

        let load_avg = System::load_average();
        let ram_total = self.sys.total_memory();
        let ram_available = self.sys.available_memory();
        let ram_used = ram_total.saturating_sub(ram_available);
        let ram_usage_pct = if ram_total > 0 {
            (ram_used as f64 / ram_total as f64) * 100.0
        } else {
            0.0
        };

        let swap_total = self.sys.total_swap();
        let swap_used = self.sys.used_swap();
        let swap_usage_pct = if swap_total > 0 {
            (swap_used as f64 / swap_total as f64) * 100.0
        } else {
            0.0
        };

        let process_count = self.sys.processes().len();
        let mut procs: Vec<ProcessInfo> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, proc_item)| {
                let uid_str = proc_item
                    .user_id()
                    .and_then(|uid| {
                        self.users
                            .get_user_by_id(uid)
                            .map(|u| u.name().to_string())
                            .or_else(|| self.uid_cache.get(&(**uid)).cloned())
                            .or_else(|| Some(uid.to_string()))
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let cmd_parts: Vec<String> = proc_item
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect();
                let cmd = if cmd_parts.is_empty() {
                    proc_item.name().to_string_lossy().to_string()
                } else {
                    cmd_parts.join(" ")
                };
                let disk_usage = proc_item.disk_usage();
                let threads = read_proc_threads(pid.as_u32()).unwrap_or(1);

                ProcessInfo {
                    pid: pid.as_u32(),
                    name: proc_item.name().to_string_lossy().to_string(),
                    cmd,
                    user: uid_str,
                    cpu_pct: proc_item.cpu_usage() as f64,
                    memory_bytes: proc_item.memory(),
                    virtual_memory_bytes: proc_item.virtual_memory(),
                    status: format!("{:?}", proc_item.status()),
                    threads,
                    disk_read_bytes: disk_usage.read_bytes,
                    disk_write_bytes: disk_usage.written_bytes,
                }
            })
            .collect();

        procs.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
        });
        procs.truncate(top_n);

        let snapshot = SystemMetricsSnapshot {
            timestamp: Utc::now(),
            uptime_secs: System::uptime(),
            cpu_usage_pct,
            cpu_per_core_pct,
            cpu_temp_celsius,
            load_avg_1m: load_avg.one,
            load_avg_5m: load_avg.five,
            load_avg_15m: load_avg.fifteen,
            ram_total_bytes: ram_total,
            ram_used_bytes: ram_used,
            ram_available_bytes: ram_available,
            ram_usage_pct,
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_used,
            swap_usage_pct,
            rx_bytes_per_sec,
            tx_bytes_per_sec,
            disk_read_bytes_per_sec,
            disk_write_bytes_per_sec,
            process_count,
            battery: collect_battery_status(),
        };

        (snapshot, procs)
    }
}

impl Default for CpuMemCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads CPU temperature from `/sys/class/hwmon` (preferred) or `/sys/class/thermal/thermal_zone*`.
pub fn read_cpu_temperature_celsius() -> Option<f64> {
    let preferred_hwmon = ["coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz"];
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        let mut fallback: Option<f64> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = fs::read_to_string(path.join("name"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if let Ok(temp_raw) = fs::read_to_string(path.join("temp1_input")) {
                if let Ok(millideg) = temp_raw.trim().parse::<i64>() {
                    let c = millideg as f64 / 1000.0;
                    if (0.0..=130.0).contains(&c) {
                        if preferred_hwmon.iter().any(|p| name.contains(p)) {
                            return Some(c);
                        }
                        if fallback.is_none() {
                            fallback = Some(c);
                        }
                    }
                }
            }
        }
        if fallback.is_some() {
            return fallback;
        }
    }

    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        let mut fallback: Option<f64> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let ztype = fs::read_to_string(path.join("type"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if let Ok(temp_raw) = fs::read_to_string(path.join("temp")) {
                if let Ok(millideg) = temp_raw.trim().parse::<i64>() {
                    let c = millideg as f64 / 1000.0;
                    if (0.0..=130.0).contains(&c) {
                        if ztype.contains("x86_pkg_temp") || ztype.contains("cpu") {
                            return Some(c);
                        }
                        if fallback.is_none() {
                            fallback = Some(c);
                        }
                    }
                }
            }
        }
        return fallback;
    }

    debug!("no thermal sensor detected in sysfs");
    None
}

fn read_proc_threads(pid: u32) -> Option<u32> {
    let status_path = Path::new("/proc").join(pid.to_string()).join("status");
    let content = fs::read_to_string(status_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

fn load_passwd_uids() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let mut parts = line.split(':');
            if let (Some(name), Some(_), Some(uid_str)) = (parts.next(), parts.next(), parts.next()) {
                if let Ok(uid) = uid_str.parse::<u32>() {
                    map.insert(uid, name.to_string());
                }
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_live_cpu_mem_and_processes() {
        let mut collector = CpuMemCollector::new();
        let (snap, procs) = collector.collect(0.0, 0.0, 0.0, 0.0, 10);
        assert!(snap.ram_total_bytes > 0);
        assert!(snap.process_count > 0);
        assert!(!procs.is_empty());
    }
}
