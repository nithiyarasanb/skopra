use std::fs;
use std::path::Path;

use futures::StreamExt;
use sysinfo::System;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use zbus::{Connection, MatchRule, MessageStream};

use sentinel_core::{BatteryStatus, HostInfo, TelemetryEvent};

/// Collects static host metadata using `sysinfo` and `/etc/os-release`.
pub fn collect_host_info(sys: &System) -> HostInfo {
    let hostname = System::host_name().unwrap_or_else(|| "ubuntu".to_string());
    let os_name = System::name().unwrap_or_else(|| "Ubuntu".to_string());
    let os_version = System::os_version().unwrap_or_else(|| "22.04".to_string());
    let kernel_version = System::kernel_version().unwrap_or_else(|| "unknown".to_string());
    let arch = std::env::consts::ARCH.to_string();
    let boot_time_unix = System::boot_time() as i64;
    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Linux CPU".to_string());
    let physical_cores = sys.physical_core_count().unwrap_or_else(|| sys.cpus().len());
    let logical_cores = sys.cpus().len();

    HostInfo {
        hostname,
        os_name,
        os_version,
        kernel_version,
        arch,
        boot_time_unix,
        cpu_brand,
        physical_cores,
        logical_cores,
        total_memory_bytes: sys.total_memory(),
    }
}

/// Reads battery and AC adapter state directly from `/sys/class/power_supply`.
pub fn collect_battery_status() -> Option<BatteryStatus> {
    let base = Path::new("/sys/class/power_supply");
    let entries = fs::read_dir(base).ok()?;

    let mut ac_connected = false;
    let mut bat_path = None;
    let mut bat_name = String::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let ptype = read_trimmed(&path.join("type")).unwrap_or_default();
        if ptype == "Mains" || name.starts_with("AC") || name.starts_with("ADP") {
            if read_trimmed(&path.join("online")).as_deref() == Some("1") {
                ac_connected = true;
            }
        } else if (ptype == "Battery" || name.starts_with("BAT")) && bat_path.is_none() {
            bat_name = name;
            bat_path = Some(path);
        }
    }

    let path = bat_path?;
    let present = read_trimmed(&path.join("present"))
        .map(|v| v == "1")
        .unwrap_or(true);
    if !present {
        return None;
    }

    let percentage = read_u64(&path.join("capacity")).map(|v| v as f64).or_else(|| {
        let now = read_u64(&path.join("energy_now")).or_else(|| read_u64(&path.join("charge_now")))?;
        let full = read_u64(&path.join("energy_full")).or_else(|| read_u64(&path.join("charge_full")))?;
        if full > 0 {
            Some((now as f64 / full as f64) * 100.0)
        } else {
            None
        }
    })?;

    let state = read_trimmed(&path.join("status")).unwrap_or_else(|| "Unknown".to_string());
    let power_uw = read_u64(&path.join("power_now")).or_else(|| {
        let current_ua = read_u64(&path.join("current_now"))?;
        let voltage_uv = read_u64(&path.join("voltage_now"))?;
        Some((current_ua.saturating_mul(voltage_uv)) / 1_000_000)
    });
    let energy_rate_watts = power_uw.map(|uw| uw as f64 / 1_000_000.0);

    let energy_now = read_u64(&path.join("energy_now"));
    let energy_full = read_u64(&path.join("energy_full"));
    let energy_design = read_u64(&path.join("energy_full_design"));

    let health_pct = match (energy_full, energy_design) {
        (Some(full), Some(design)) if design > 0 => Some(((full as f64 / design as f64) * 100.0).min(100.0)),
        _ => None,
    };

    let (time_to_empty_secs, time_to_full_secs) = match (power_uw, energy_now, energy_full) {
        (Some(p), Some(now), Some(full)) if p > 100_000 => {
            if state.eq_ignore_ascii_case("Discharging") {
                (Some((now * 3600) / p), None)
            } else if state.eq_ignore_ascii_case("Charging") && full > now {
                (None, Some(((full - now) * 3600) / p))
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    };

    Some(BatteryStatus {
        present: true,
        name: bat_name,
        percentage,
        state,
        energy_rate_watts,
        time_to_empty_secs,
        time_to_full_secs,
        health_pct,
        ac_connected,
    })
}

/// Watches `org.freedesktop.login1.Manager` `PrepareForSleep` D-Bus signal so rate collectors
/// reset baselines gracefully on suspend/resume without artificial spike artifacts.
pub async fn watch_sleep_resume(tx: mpsc::Sender<TelemetryEvent>) {
    let conn = match Connection::system().await {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "system D-Bus unavailable for PrepareForSleep watcher");
            return;
        }
    };

    let rule = match MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Manager")
        .and_then(|b| b.member("PrepareForSleep"))
        .map(|b| b.build())
    {
        Ok(r) => r,
        Err(err) => {
            warn!(%err, "failed to construct PrepareForSleep match rule");
            return;
        }
    };

    let mut stream = match MessageStream::for_match_rule(rule, &conn, Some(16)).await {
        Ok(s) => s,
        Err(err) => {
            warn!(%err, "failed to subscribe to PrepareForSleep D-Bus signal");
            return;
        }
    };

    while let Some(msg) = stream.next().await {
        if let Ok(message) = msg {
            if let Ok(sleeping) = message.body().deserialize::<bool>() {
                debug!(sleeping, "received systemd-logind PrepareForSleep event");
                let _ = tx.try_send(TelemetryEvent::SleepResume { sleeping });
            }
        }
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_u64(path: &Path) -> Option<u64> {
    read_trimmed(path)?.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_real_host_info() {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let host = collect_host_info(&sys);
        assert!(!host.hostname.is_empty());
        assert!(host.logical_cores >= 1);
        assert!(host.total_memory_bytes > 0);
    }
}
