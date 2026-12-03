use std::fs;
use std::path::Path;

use tokio::process::Command;
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

use sentinel_core::WifiStatus;

/// Queries Wi-Fi interface state, SSID, signal strength (dBm & %), frequency/channel,
/// and bitrate via NetworkManager D-Bus + `/proc/net/wireless` + `iw` fallback.
pub async fn collect_wifi_status() -> WifiStatus {
    let wireless_iface = find_wireless_interface();
    let Some(iface) = wireless_iface else {
        return WifiStatus {
            available: false,
            connected: false,
            interface: None,
            ssid: None,
            bssid: None,
            frequency_mhz: None,
            channel: None,
            signal_dbm: None,
            signal_quality_pct: None,
            noise_dbm: None,
            rx_bitrate_mbps: None,
            tx_bitrate_mbps: None,
            tx_retries: None,
            link_state: "No wireless hardware detected".to_string(),
        };
    };

    let mut status = WifiStatus {
        available: true,
        connected: false,
        interface: Some(iface.clone()),
        ssid: None,
        bssid: None,
        frequency_mhz: None,
        channel: None,
        signal_dbm: None,
        signal_quality_pct: None,
        noise_dbm: None,
        rx_bitrate_mbps: None,
        tx_bitrate_mbps: None,
        tx_retries: None,
        link_state: "Disconnected".to_string(),
    };

    if let Some((link_q, level_dbm, noise_dbm, retries)) = read_proc_net_wireless(&iface) {
        status.signal_dbm = Some(level_dbm);
        status.noise_dbm = Some(noise_dbm);
        status.tx_retries = Some(retries);
        status.signal_quality_pct = Some(((link_q.min(70.0) / 70.0) * 100.0).round() as u8);
    }

    // Query NetworkManager D-Bus for rich AP metadata.
    if let Ok(nm) = query_nm_wifi_dbus(&iface).await {
        if nm.ssid.is_some() {
            status.connected = true;
            status.link_state = "Connected".to_string();
        }
        if nm.ssid.is_some() {
            status.ssid = nm.ssid;
        }
        if nm.bssid.is_some() {
            status.bssid = nm.bssid;
        }
        if nm.frequency_mhz.is_some() {
            status.frequency_mhz = nm.frequency_mhz;
            status.channel = nm.frequency_mhz.and_then(freq_to_channel);
        }
        if nm.strength_pct.is_some() {
            status.signal_quality_pct = nm.strength_pct;
        }
        if nm.bitrate_kbps.is_some() {
            status.tx_bitrate_mbps = nm.bitrate_kbps.map(|k| k as f64 / 1000.0);
        }
    }

    // `iw dev <iface> link` gives exact signal dBm, rx/tx bitrate, and SSID on Ubuntu.
    if let Ok(output) = Command::new("iw").args(["dev", &iface, "link"]).output().await {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            parse_iw_link_into(&text, &mut status);
        }
    }

    status
}

#[derive(Default)]
struct NmWifiInfo {
    ssid: Option<String>,
    bssid: Option<String>,
    frequency_mhz: Option<u32>,
    strength_pct: Option<u8>,
    bitrate_kbps: Option<u32>,
}

async fn query_nm_wifi_dbus(target_iface: &str) -> Result<NmWifiInfo, zbus::Error> {
    let conn = Connection::system().await?;
    let nm = Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    )
    .await?;

    let devices: Vec<OwnedObjectPath> = nm.call("GetDevices", &()).await?;
    for dev_path in devices {
        let dev = Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            dev_path.as_str(),
            "org.freedesktop.NetworkManager.Device",
        )
        .await?;
        let iface: String = dev.get_property("Interface").await.unwrap_or_default();
        if iface != target_iface {
            continue;
        }
        let dev_type: u32 = dev.get_property("DeviceType").await.unwrap_or(0);
        if dev_type != 2 {
            continue;
        }
        let wifi = Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            dev_path.as_str(),
            "org.freedesktop.NetworkManager.Device.Wireless",
        )
        .await?;
        let ap_path: OwnedObjectPath = wifi.get_property("ActiveAccessPoint").await?;
        if ap_path.as_str() == "/" {
            return Ok(NmWifiInfo::default());
        }
        let bitrate: u32 = wifi.get_property("Bitrate").await.unwrap_or(0);

        let ap = Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            ap_path.as_str(),
            "org.freedesktop.NetworkManager.AccessPoint",
        )
        .await?;
        let ssid_bytes: Vec<u8> = ap.get_property("Ssid").await.unwrap_or_default();
        let ssid = if ssid_bytes.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(&ssid_bytes).to_string())
        };
        let bssid: Option<String> = ap.get_property("HwAddress").await.ok();
        let frequency_mhz: Option<u32> = ap.get_property("Frequency").await.ok();
        let strength_pct: Option<u8> = ap.get_property("Strength").await.ok();

        return Ok(NmWifiInfo {
            ssid,
            bssid,
            frequency_mhz,
            strength_pct,
            bitrate_kbps: (bitrate > 0).then_some(bitrate),
        });
    }

    Ok(NmWifiInfo::default())
}

fn find_wireless_interface() -> Option<String> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if Path::new(&format!("/sys/class/net/{name}/wireless")).exists() {
            return Some(name);
        }
    }
    None
}

fn read_proc_net_wireless(iface: &str) -> Option<(f64, i32, i32, u64)> {
    let content = fs::read_to_string("/proc/net/wireless").ok()?;
    for line in content.lines().skip(2) {
        let trimmed = line.trim();
        let Some((name_part, rest)) = trimmed.split_once(':') else {
            continue;
        };
        if name_part.trim() != iface {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 8 {
            let link = cols[1].trim_end_matches('.').parse::<f64>().unwrap_or(0.0);
            let level = cols[2].trim_end_matches('.').parse::<i32>().unwrap_or(-90);
            let noise = cols[3].trim_end_matches('.').parse::<i32>().unwrap_or(-256);
            let retries = cols[7].parse::<u64>().unwrap_or(0);
            return Some((link, level, noise, retries));
        }
    }
    None
}

pub fn parse_iw_link_into(text: &str, status: &mut WifiStatus) {
    if text.contains("Not connected.") {
        status.connected = false;
        status.link_state = "Disconnected".to_string();
        return;
    }
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Connected to ") {
            status.connected = true;
            status.link_state = "Connected".to_string();
            if let Some(bssid) = rest.split_whitespace().next() {
                status.bssid = Some(bssid.to_string());
            }
        } else if let Some(ssid) = t.strip_prefix("SSID:") {
            status.ssid = Some(ssid.trim().to_string());
        } else if let Some(freq) = t.strip_prefix("freq:") {
            if let Ok(f) = freq.trim().parse::<f64>() {
                let mhz = f.round() as u32;
                status.frequency_mhz = Some(mhz);
                status.channel = freq_to_channel(mhz);
            }
        } else if let Some(sig) = t.strip_prefix("signal:") {
            if let Some(dbm) = sig.trim().split_whitespace().next().and_then(|s| s.parse::<i32>().ok()) {
                status.signal_dbm = Some(dbm);
                let pct = ((dbm + 100).clamp(0, 60) as f64 / 60.0 * 100.0).round() as u8;
                if status.signal_quality_pct.is_none() {
                    status.signal_quality_pct = Some(pct);
                }
            }
        } else if let Some(rx) = t.strip_prefix("rx bitrate:") {
            if let Some(mbps) = rx.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
                status.rx_bitrate_mbps = Some(mbps);
            }
        } else if let Some(tx) = t.strip_prefix("tx bitrate:") {
            if let Some(mbps) = tx.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
                status.tx_bitrate_mbps = Some(mbps);
            }
        }
    }
}

fn freq_to_channel(mhz: u32) -> Option<u32> {
    match mhz {
        2412..=2472 => Some((mhz - 2407) / 5),
        2484 => Some(14),
        5180..=5885 => Some((mhz - 5000) / 5),
        5955..=7115 => Some((mhz - 5950) / 5),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iw_link_output() {
        let mut st = WifiStatus {
            available: true,
            connected: false,
            interface: Some("wlo1".into()),
            ssid: None,
            bssid: None,
            frequency_mhz: None,
            channel: None,
            signal_dbm: None,
            signal_quality_pct: None,
            noise_dbm: None,
            rx_bitrate_mbps: None,
            tx_bitrate_mbps: None,
            tx_retries: None,
            link_state: "Disconnected".into(),
        };
        let raw = "Connected to 04:ab:08:90:bb:0a (on wlo1)\n\tSSID: TestNet\n\tfreq: 2422.0\n\tsignal: -62 dBm\n\trx bitrate: 144.4 MBit/s\n\ttx bitrate: 130.0 MBit/s\n";
        parse_iw_link_into(raw, &mut st);
        assert!(st.connected);
        assert_eq!(st.ssid.as_deref(), Some("TestNet"));
        assert_eq!(st.channel, Some(3));
        assert_eq!(st.signal_dbm, Some(-62));
        assert_eq!(st.rx_bitrate_mbps, Some(144.4));
    }
}
