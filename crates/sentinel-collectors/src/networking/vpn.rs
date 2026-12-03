use std::collections::HashSet;
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use zbus::zvariant::{ObjectPath, OwnedObjectPath};
use zbus::{Connection, Proxy};

use sentinel_core::validation::{
    validate_https_url, validate_ovpn_content, validate_ovpn_profile_name,
};
use sentinel_core::{
    NetworkInterfaceInfo, OpenVpn3AuthPrompt, OpenVpn3ProfileInfo, SentinelError, SentinelResult,
    VpnConnection,
};

/// Passively monitors OpenVPN, OpenVPN3, NetworkManager VPNs, and WireGuard/tun interfaces.
/// Never stores VPN passwords and never automatically restarts VPN/network services.
pub async fn collect_vpn_connections(interfaces: &[NetworkInterfaceInfo]) -> Vec<VpnConnection> {
    let mut conns = Vec::new();
    let mut seen_names = HashSet::new();

    // 1. NetworkManager active VPN connections via D-Bus.
    if let Ok(nm_vpns) = query_nm_active_vpns().await {
        for vpn in nm_vpns {
            seen_names.insert(vpn.name.clone());
            conns.push(vpn);
        }
    }

    // 2. OpenVPN3 user sessions via D-Bus (`net.openvpn.v3.sessions`) + `openvpn3 sessions-list`.
    let ovpn3_version = query_openvpn3_dbus_version().await;
    if let Ok(dbus_sessions) = query_openvpn3_dbus_sessions(ovpn3_version.as_deref()).await {
        for mut vpn in dbus_sessions {
            correlate_vpn_interface(&mut vpn, interfaces);
            if seen_names.insert(vpn.name.clone()) {
                conns.push(vpn);
            }
        }
    }

    for mut vpn in query_openvpn3_cli(ovpn3_version.as_deref()).await {
        correlate_vpn_interface(&mut vpn, interfaces);
        if seen_names.insert(vpn.name.clone()) {
            conns.push(vpn);
        }
    }

    // 3. Systemd OpenVPN / OpenVPN3 units (e.g., `openvpn3-session@TIBLE-NEW.service`, `openvpn@*`).
    for mut vpn in query_systemd_openvpn_units(ovpn3_version.as_deref()).await {
        correlate_vpn_interface(&mut vpn, interfaces);
        if seen_names.insert(vpn.name.clone()) {
            conns.push(vpn);
        }
    }

    // 4. Configured OpenVPN3 profiles (`openvpn3 configs-list`) not already active above.
    for vpn in query_openvpn3_configs(ovpn3_version.as_deref()).await {
        if seen_names.insert(vpn.name.clone()) {
            conns.push(vpn);
        }
    }

    // 5. Fallback: unattributed active tun/tap/wg interfaces.
    let covered_ifaces: HashSet<String> = conns
        .iter()
        .filter_map(|c| c.interface.clone())
        .collect();
    for iface in interfaces {
        if iface.is_vpn && !covered_ifaces.contains(&iface.name) {
            conns.push(VpnConnection {
                name: format!("Tunnel {}", iface.name),
                provider: if iface.name.starts_with("wg") {
                    "WireGuard".to_string()
                } else {
                    "TUN/TAP".to_string()
                },
                state: if iface.oper_state == "down" {
                    "Disconnected".to_string()
                } else {
                    "Connected".to_string()
                },
                interface: Some(iface.name.clone()),
                local_ip: iface.ipv4_addrs.first().cloned(),
                remote_ip: None,
                service_unit: None,
                details: format!("MTU {} · state {}", iface.mtu, iface.oper_state),
            });
        }
    }

    conns
}

fn correlate_vpn_interface(vpn: &mut VpnConnection, interfaces: &[NetworkInterfaceInfo]) {
    if let Some(ref ifname) = vpn.interface {
        if let Some(iface) = interfaces.iter().find(|i| &i.name == ifname) {
            if vpn.local_ip.is_none() {
                vpn.local_ip = iface.ipv4_addrs.first().cloned();
            }
        }
        return;
    }

    if vpn.state.eq_ignore_ascii_case("Connected") {
        if let Some(tun) = interfaces.iter().find(|i| i.is_vpn && i.oper_state != "down") {
            vpn.interface = Some(tun.name.clone());
            vpn.local_ip = tun.ipv4_addrs.first().cloned();
        }
    }
}

async fn query_nm_active_vpns() -> Result<Vec<VpnConnection>, zbus::Error> {
    let conn = Connection::system().await?;
    let nm = Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    )
    .await?;

    let active_paths: Vec<OwnedObjectPath> = nm.get_property("ActiveConnections").await?;
    let mut out = Vec::new();
    for path in active_paths {
        let active = Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            path.as_str(),
            "org.freedesktop.NetworkManager.Connection.Active",
        )
        .await?;
        let is_vpn: bool = active.get_property("Vpn").await.unwrap_or(false);
        let conn_type: String = active.get_property("Type").await.unwrap_or_default();
        if !is_vpn && conn_type != "vpn" && conn_type != "wireguard" {
            continue;
        }
        let id: String = active.get_property("Id").await.unwrap_or_else(|_| "NM-VPN".into());
        let state_num: u32 = active.get_property("State").await.unwrap_or(0);
        let state = match state_num {
            2 => "Connected",
            1 => "Connecting",
            3 => "Disconnecting",
            4 => "Disconnected",
            _ => "Unknown",
        }
        .to_string();

        out.push(VpnConnection {
            name: id,
            provider: "NetworkManager VPN".to_string(),
            state,
            interface: None,
            local_ip: None,
            remote_ip: None,
            service_unit: None,
            details: format!("type={conn_type}"),
        });
    }
    Ok(out)
}

async fn query_openvpn3_dbus_version() -> Option<String> {
    let conn = Connection::system().await.ok()?;
    let proxy = Proxy::new(
        &conn,
        "net.openvpn.v3.sessions",
        "/net/openvpn/v3/sessions",
        "net.openvpn.v3.sessions",
    )
    .await
    .ok()?;
    proxy.get_property::<String>("version").await.ok()
}

async fn query_openvpn3_dbus_sessions(
    ovpn3_version: Option<&str>,
) -> Result<Vec<VpnConnection>, zbus::Error> {
    let conn = Connection::system().await?;
    let mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.sessions",
        "/net/openvpn/v3/sessions",
        "net.openvpn.v3.sessions",
    )
    .await?;

    let paths: Vec<OwnedObjectPath> = mgr.call("FetchAvailableSessions", &()).await?;
    let mut out = Vec::new();
    for path in paths {
        let sess = Proxy::new(
            &conn,
            "net.openvpn.v3.sessions",
            path.as_str(),
            "net.openvpn.v3.sessions",
        )
        .await?;
        let name: String = sess
            .get_property("config_name")
            .await
            .unwrap_or_else(|_| "OpenVPN3 Session".to_string());
        let device: Option<String> = sess
            .get_property::<String>("device_name")
            .await
            .ok()
            .filter(|s| !s.is_empty());
        let status_tuple: Option<(u32, u32, String)> = sess.get_property("status").await.ok();
        let status_msg = status_tuple
            .as_ref()
            .map(|(_, _, msg)| msg.clone())
            .unwrap_or_else(|| "Connected".to_string());
        let state = normalize_ovpn3_state(&status_msg);
        let ver_note = ovpn3_version
            .map(|v| format!(" · OpenVPN3 {v}"))
            .unwrap_or_default();

        out.push(VpnConnection {
            name,
            provider: "OpenVPN3".to_string(),
            state,
            interface: device,
            local_ip: None,
            remote_ip: None,
            service_unit: None,
            details: format!("D-Bus session: {status_msg}{ver_note}"),
        });
    }
    Ok(out)
}

async fn query_openvpn3_cli(ovpn3_version: Option<&str>) -> Vec<VpnConnection> {
    let Ok(output) = Command::new("openvpn3").arg("sessions-list").output().await else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut list = parse_openvpn3_sessions_output(&text);
    if let Some(ver) = ovpn3_version {
        for item in &mut list {
            item.details = format!("{} · OpenVPN3 {ver}", item.details);
        }
    }
    list
}

async fn query_openvpn3_configs(ovpn3_version: Option<&str>) -> Vec<VpnConnection> {
    let Ok(output) = Command::new("openvpn3").arg("configs-list").output().await else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_openvpn3_configs_output(&text, ovpn3_version)
}

pub fn parse_openvpn3_configs_output(
    text: &str,
    ovpn3_version: Option<&str>,
) -> Vec<VpnConnection> {
    if text.contains("No configurations available") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let ver_suffix = ovpn3_version
        .map(|v| format!(" · OpenVPN3 {v}"))
        .unwrap_or_default();

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with("Configuration Name")
            || t.starts_with("---")
            || t.chars().all(|c| c == '-')
            || t.starts_with("Owner")
        {
            continue;
        }
        // Columns: "<ConfigName>   <Last used / Owner>"
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let name = parts[0].to_string();
        let last_used = if parts.len() >= 3 {
            format!("last used {} {}", parts[1], parts[2])
        } else {
            "configured profile".to_string()
        };
        out.push(VpnConnection {
            name,
            provider: "OpenVPN3".to_string(),
            state: "Disconnected".to_string(),
            interface: None,
            local_ip: None,
            remote_ip: None,
            service_unit: None,
            details: format!("OpenVPN3 config ({last_used}){ver_suffix}"),
        });
    }
    out
}

pub fn parse_openvpn3_sessions_output(text: &str) -> Vec<VpnConnection> {
    if text.contains("No sessions available") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut name = None;
    let mut device = None;
    let mut status = None;
    let mut remote = None;

    let flush = |out: &mut Vec<VpnConnection>,
                 name: &mut Option<String>,
                 device: &mut Option<String>,
                 status: &mut Option<String>,
                 remote: &mut Option<String>| {
        if let Some(n) = name.take() {
            let st_raw = status.take().unwrap_or_else(|| "Unknown".into());
            let norm_state = normalize_ovpn3_state(&st_raw);
            out.push(VpnConnection {
                name: n,
                provider: "OpenVPN3".to_string(),
                state: norm_state,
                interface: device.take(),
                local_ip: None,
                remote_ip: remote.take(),
                service_unit: None,
                details: st_raw,
            });
        }
    };

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----") {
            flush(&mut out, &mut name, &mut device, &mut status, &mut remote);
            continue;
        }
        if let Some(val) = t.strip_prefix("Config name:") {
            name = Some(val.trim().to_string());
        } else if let Some(val) = t.strip_prefix("Device:") {
            device = Some(val.trim().to_string());
        } else if let Some(val) = t.strip_prefix("Status:") {
            status = Some(val.trim().to_string());
        } else if let Some(val) = t.strip_prefix("Session name:") {
            if remote.is_none() {
                remote = Some(val.trim().to_string());
            }
        }
    }
    flush(&mut out, &mut name, &mut device, &mut status, &mut remote);
    out
}

fn normalize_ovpn3_state(st_raw: &str) -> String {
    if st_raw.contains("Client connected") || st_raw.contains("Connection, Client connected") {
        "Connected".to_string()
    } else if st_raw.contains("Authentication") || st_raw.contains("Web auth") {
        "AuthRequired".to_string()
    } else if st_raw.contains("Connecting") {
        "Connecting".to_string()
    } else if st_raw.contains("Failed") || st_raw.contains("Error") {
        "Error".to_string()
    } else {
        st_raw.to_string()
    }
}

async fn query_systemd_openvpn_units(ovpn3_version: Option<&str>) -> Vec<VpnConnection> {
    let Ok(output) = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--no-pager",
            "--full",
            "--plain",
            "openvpn*",
        ])
        .output()
        .await
    else {
        return Vec::new();
    };

    if !output.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&output.stdout);
    parse_systemd_openvpn_units(&text, ovpn3_version)
}

pub fn parse_systemd_openvpn_units(text: &str, ovpn3_version: Option<&str>) -> Vec<VpnConnection> {
    let mut out = Vec::new();
    let ver_suffix = ovpn3_version
        .map(|v| format!(" · OpenVPN3 {v}"))
        .unwrap_or_default();

    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let unit = cols[0].trim_start_matches('●').trim();
        let active = cols[2];
        let sub = cols[3];
        if !unit.contains('@') && !unit.starts_with("openvpn") {
            continue;
        }
        if unit == "openvpn.service" && active == "active" && sub == "exited" {
            // Ubuntu wrapper service
            continue;
        }
        let profile = unit
            .split_once('@')
            .map(|(_, p)| p.trim_end_matches(".service").trim_end_matches('…').to_string())
            .unwrap_or_else(|| unit.trim_end_matches(".service").to_string());
        let is_v3 = unit.starts_with("openvpn3");
        let provider = if is_v3 {
            "OpenVPN3"
        } else {
            "OpenVPN"
        };
        let state = if active == "failed" {
            "Error"
        } else if active == "active" && sub == "running" {
            "Connected"
        } else if active == "activating" {
            "Connecting"
        } else {
            "Disconnected"
        };
        let details = if is_v3 {
            format!("systemd {active}/{sub}{ver_suffix}")
        } else {
            format!("systemd {active}/{sub}")
        };
        out.push(VpnConnection {
            name: profile,
            provider: provider.to_string(),
            state: state.to_string(),
            interface: None,
            local_ip: None,
            remote_ip: None,
            service_unit: Some(unit.to_string()),
            details,
        });
    }
    out
}

/// Lists all available OpenVPN3 configuration profiles (user-imported D-Bus configs + active systemd units).
pub async fn list_openvpn3_profiles() -> SentinelResult<Vec<OpenVpn3ProfileInfo>> {
    let ovpn3_version = query_openvpn3_dbus_version().await;
    let ver_note = ovpn3_version
        .as_deref()
        .map(|v| format!("OpenVPN3 {v}"))
        .unwrap_or_else(|| "OpenVPN3".to_string());

    let active_dbus = query_openvpn3_dbus_sessions(ovpn3_version.as_deref())
        .await
        .unwrap_or_default();
    let active_systemd = query_systemd_openvpn_units(ovpn3_version.as_deref()).await;

    let mut profiles = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(conn) = Connection::system().await {
        if let Ok(cfg_mgr) = Proxy::new(
            &conn,
            "net.openvpn.v3.configuration",
            "/net/openvpn/v3/configuration",
            "net.openvpn.v3.configuration",
        )
        .await
        {
            if let Ok(paths) = cfg_mgr.call::<_, _, Vec<OwnedObjectPath>>("FetchAvailableConfigs", &()).await {
                let dbus_session_paths = fetch_dbus_session_map(&conn).await;
                for path in paths {
                    let Ok(cfg_proxy) = Proxy::new(
                        &conn,
                        "net.openvpn.v3.configuration",
                        path.as_str(),
                        "net.openvpn.v3.configuration",
                    )
                    .await
                    else {
                        continue;
                    };
                    let name: String = cfg_proxy
                        .get_property("name")
                        .await
                        .unwrap_or_else(|_| "unknown".to_string());
                    let persistent: bool = cfg_proxy.get_property("persistent").await.unwrap_or(true);
                    let owner: u32 = cfg_proxy.get_property("owner").await.unwrap_or(0);

                    let matched_dbus = active_dbus.iter().find(|v| v.name == name);
                    let matched_sys = active_systemd.iter().find(|v| v.name == name && v.provider == "OpenVPN3");
                    let active_state = matched_dbus
                        .or(matched_sys)
                        .map(|v| v.state.clone())
                        .unwrap_or_else(|| "Disconnected".to_string());

                    let session_path = dbus_session_paths.get(&name).cloned();
                    let service_unit = matched_sys.and_then(|s| s.service_unit.clone());
                    let managed_by = if service_unit.is_some() && session_path.is_none() {
                        "systemd".to_string()
                    } else {
                        "user-dbus".to_string()
                    };

                    let mut details = format!("{ver_note} · owner UID {owner}");
                    if let Ok(overrides) = cfg_proxy
                        .get_property::<std::collections::HashMap<String, zbus::zvariant::OwnedValue>>("overrides")
                        .await
                    {
                        if let Some(val) = overrides.get("allow-compression") {
                            if let Ok(mode) = <&str>::try_from(val) {
                                details.push_str(&format!(" · compression={mode}"));
                            }
                        }
                    }

                    seen.insert(name.clone());
                    profiles.push(OpenVpn3ProfileInfo {
                        name,
                        dbus_path: Some(path.to_string()),
                        persistent,
                        active_state,
                        active_session_path: session_path,
                        service_unit,
                        managed_by,
                        details,
                    });
                }
            }
        }
    }

    // Include any systemd-managed OpenVPN3 sessions not exposed to current user's FetchAvailableConfigs.
    for sys in active_systemd {
        if sys.provider == "OpenVPN3" && seen.insert(sys.name.clone()) {
            profiles.push(OpenVpn3ProfileInfo {
                name: sys.name,
                dbus_path: None,
                persistent: true,
                active_state: sys.state,
                active_session_path: None,
                service_unit: sys.service_unit,
                managed_by: "systemd".to_string(),
                details: sys.details,
            });
        }
    }

    Ok(profiles)
}

async fn fetch_dbus_session_map(conn: &Connection) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(mgr) = Proxy::new(
        conn,
        "net.openvpn.v3.sessions",
        "/net/openvpn/v3/sessions",
        "net.openvpn.v3.sessions",
    )
    .await
    else {
        return map;
    };
    let Ok(paths) = mgr.call::<_, _, Vec<OwnedObjectPath>>("FetchAvailableSessions", &()).await else {
        return map;
    };
    for path in paths {
        if let Ok(sess) = Proxy::new(
            conn,
            "net.openvpn.v3.sessions",
            path.as_str(),
            "net.openvpn.v3.sessions",
        )
        .await
        {
            if let Ok(name) = sess.get_property::<String>("config_name").await {
                map.insert(name, path.to_string());
            }
        }
    }
    map
}

/// Imports an `.ovpn` configuration string directly into `net.openvpn.v3.configuration` over D-Bus.
pub async fn import_openvpn3_profile(
    name: &str,
    ovpn_content: &str,
    overwrite: bool,
) -> SentinelResult<OpenVpn3ProfileInfo> {
    let valid_name = validate_ovpn_profile_name(name)?;
    validate_ovpn_content(ovpn_content)?;

    let conn = Connection::system()
        .await
        .map_err(|e| SentinelError::Dbus(format!("cannot connect to system D-Bus: {e}")))?;
    let cfg_mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.configuration",
        "/net/openvpn/v3/configuration",
        "net.openvpn.v3.configuration",
    )
    .await
    .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 configuration service unavailable: {e}")))?;

    let existing: Vec<OwnedObjectPath> = cfg_mgr
        .call("LookupConfigName", &(valid_name.as_str(),))
        .await
        .unwrap_or_default();

    if !existing.is_empty() {
        if !overwrite {
            return Err(SentinelError::Validation(format!(
                "OpenVPN3 profile '{valid_name}' already exists; enable overwrite to replace it"
            )));
        }
        for path in existing {
            if let Ok(obj) = Proxy::new(
                &conn,
                "net.openvpn.v3.configuration",
                path.as_str(),
                "net.openvpn.v3.configuration",
            )
            .await
            {
                let _ = obj.call::<_, _, ()>("Remove", &()).await;
            }
        }
    }

    let imported_path: OwnedObjectPath = cfg_mgr
        .call(
            "Import",
            &(valid_name.as_str(), ovpn_content, false, true),
        )
        .await
        .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 Import failed: {e}")))?;

    if let Err(err) =
        ensure_openvpn3_compression_override(&conn, imported_path.as_str(), "asym").await
    {
        warn!(name = %valid_name, %err, "unable to set OpenVPN3 allow-compression=asym override");
    }

    info!(name = %valid_name, path = %imported_path, "imported OpenVPN3 profile via D-Bus");

    Ok(OpenVpn3ProfileInfo {
        name: valid_name,
        dbus_path: Some(imported_path.to_string()),
        persistent: true,
        active_state: "Disconnected".to_string(),
        active_session_path: None,
        service_unit: None,
        managed_by: "user-dbus".to_string(),
        details: "Imported via OpenVPN3 D-Bus · compression=asym".to_string(),
    })
}

/// Ensures OpenVPN3 profile has `--allow-compression` set (typically `"asym"`) over D-Bus `SetOverride`,
/// falling back cleanly to `openvpn3 config-manage --config-path ... --allow-compression <mode>`.
pub async fn ensure_openvpn3_compression_override(
    conn: &Connection,
    cfg_path: &str,
    mode: &str,
) -> SentinelResult<()> {
    let clean_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "asym" => "asym",
        "yes" => "yes",
        "no" => "no",
        other => {
            return Err(SentinelError::Validation(format!(
                "invalid OpenVPN3 compression mode '{other}'"
            )));
        }
    };

    if let Ok(cfg_proxy) = Proxy::new(
        conn,
        "net.openvpn.v3.configuration",
        cfg_path,
        "net.openvpn.v3.configuration",
    )
    .await
    {
        if cfg_proxy
            .call::<_, _, ()>(
                "SetOverride",
                &("allow-compression", zbus::zvariant::Value::from(clean_mode)),
            )
            .await
            .is_ok()
        {
            info!(path = %cfg_path, allow_compression = clean_mode, "configured OpenVPN3 compression override via D-Bus");
            return Ok(());
        }
    }

    let out = timeout(
        Duration::from_secs(4),
        Command::new("openvpn3")
            .args([
                "config-manage",
                "--config-path",
                cfg_path,
                "--allow-compression",
                clean_mode,
            ])
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| SentinelError::Collector {
        collector: "vpn".into(),
        message: "openvpn3 config-manage timed out".into(),
    })?
    .map_err(SentinelError::Io)?;

    if out.status.success() {
        info!(path = %cfg_path, allow_compression = clean_mode, "configured OpenVPN3 compression override via CLI");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(SentinelError::Dbus(format!(
            "failed setting OpenVPN3 allow-compression={clean_mode}: {stderr}"
        )))
    }
}

/// Removes an imported OpenVPN3 profile via `net.openvpn.v3.configuration`.
pub async fn remove_openvpn3_profile(name: &str) -> SentinelResult<()> {
    let valid_name = validate_ovpn_profile_name(name)?;
    let conn = Connection::system()
        .await
        .map_err(|e| SentinelError::Dbus(format!("cannot connect to system D-Bus: {e}")))?;
    let cfg_mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.configuration",
        "/net/openvpn/v3/configuration",
        "net.openvpn.v3.configuration",
    )
    .await
    .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    let paths: Vec<OwnedObjectPath> = cfg_mgr
        .call("LookupConfigName", &(valid_name.as_str(),))
        .await
        .map_err(|e| SentinelError::Dbus(e.to_string()))?;
    if paths.is_empty() {
        return Err(SentinelError::NotFound(format!(
            "OpenVPN3 profile '{valid_name}' not found or owned by system service"
        )));
    }

    for path in paths {
        let obj = Proxy::new(
            &conn,
            "net.openvpn.v3.configuration",
            path.as_str(),
            "net.openvpn.v3.configuration",
        )
        .await
        .map_err(|e| SentinelError::Dbus(e.to_string()))?;
        obj.call::<_, _, ()>("Remove", &())
            .await
            .map_err(|e| SentinelError::Dbus(format!("failed removing profile: {e}")))?;
    }
    Ok(())
}

/// Starts a user-initiated OpenVPN3 session over D-Bus, captures any OAuth2 WebAuth URL
/// (`StatusMajor::SESSION=3, StatusMinor::SESS_AUTH_URL=22` or `ClientAttentionGroup::OPEN_URL=9`),
/// opens the validated `https://` URL in the browser if requested, and streams live status callbacks.
pub async fn start_openvpn3_oauth_session<F>(
    config_name: &str,
    open_browser: bool,
    on_event: F,
) -> SentinelResult<OpenVpn3AuthPrompt>
where
    F: Fn(OpenVpn3AuthPrompt) + Send + Sync + 'static,
{
    let valid_name = validate_ovpn_profile_name(config_name)?;
    let conn = Connection::system()
        .await
        .map_err(|e| SentinelError::Dbus(format!("cannot connect to system D-Bus: {e}")))?;

    let cfg_mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.configuration",
        "/net/openvpn/v3/configuration",
        "net.openvpn.v3.configuration",
    )
    .await
    .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    let cfg_paths: Vec<OwnedObjectPath> = cfg_mgr
        .call("LookupConfigName", &(valid_name.as_str(),))
        .await
        .map_err(|e| SentinelError::Dbus(e.to_string()))?;
    let cfg_path = cfg_paths.into_iter().next().ok_or_else(|| {
        SentinelError::NotFound(format!(
            "No user-owned OpenVPN3 config named '{valid_name}'. Upload the .ovpn profile first."
        ))
    })?;

    let sess_mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.sessions",
        "/net/openvpn/v3/sessions",
        "net.openvpn.v3.sessions",
    )
    .await
    .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    let cfg_obj_ref: ObjectPath<'_> = cfg_path.as_ref();
    let session_path: OwnedObjectPath = sess_mgr
        .call("NewTunnel", &(cfg_obj_ref,))
        .await
        .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 NewTunnel failed: {e}")))?;

    let sess_proxy = Proxy::new(
        &conn,
        "net.openvpn.v3.sessions",
        session_path.as_str(),
        "net.openvpn.v3.sessions",
    )
    .await
    .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    // Wait briefly until OpenVPN3 backend is ready, then initiate Connect().
    let mut ready_err = None;
    for _ in 0..8 {
        match sess_proxy.call::<_, _, ()>("Ready", &()).await {
            Ok(()) => {
                ready_err = None;
                break;
            }
            Err(err) => {
                ready_err = Some(err);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    if let Some(err) = ready_err {
        return Err(SentinelError::Dbus(format!("OpenVPN3 Ready failed: {err}")));
    }

    sess_proxy
        .call::<_, _, ()>("Connect", &())
        .await
        .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 Connect failed: {e}")))?;

    let sess_path_str = session_path.to_string();
    let name_clone = valid_name.clone();
    let mut initial_prompt = OpenVpn3AuthPrompt {
        session_path: sess_path_str.clone(),
        config_name: valid_name.clone(),
        auth_kind: "connecting".to_string(),
        auth_url: None,
        message: "Connecting to OpenVPN3 tunnel...".to_string(),
        timestamp: Utc::now(),
    };

    let mut seen_auth_url: Option<String> = None;

    // Wait up to 4s synchronously so OAuth2 URL is often returned immediately to the caller.
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if let Some(prompt) = poll_session_prompt(&sess_proxy, &sess_path_str, &name_clone).await {
            if prompt.auth_kind == "oauth_url" {
                if let Some(ref url) = prompt.auth_url {
                    if seen_auth_url.as_deref() != Some(url.as_str()) {
                        seen_auth_url = Some(url.clone());
                        if open_browser {
                            let _ = open_https_url_in_browser(url);
                        }
                    }
                }
                initial_prompt = prompt.clone();
                on_event(prompt);
                break;
            } else if prompt.auth_kind == "connected" || prompt.auth_kind == "failed" {
                initial_prompt = prompt.clone();
                on_event(prompt);
                return Ok(initial_prompt);
            }
        }
    }

    // Continue watching OAuth2 completion / connection transition in background up to 3 minutes.
    let conn_bg = conn;
    let sess_path_bg = session_path;
    tokio::spawn(async move {
        let Ok(proxy_bg) = Proxy::new(
            &conn_bg,
            "net.openvpn.v3.sessions",
            sess_path_bg.as_str(),
            "net.openvpn.v3.sessions",
        )
        .await
        else {
            return;
        };
        let sp = sess_path_bg.to_string();
        for _ in 0..360 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let Some(prompt) = poll_session_prompt(&proxy_bg, &sp, &name_clone).await else {
                break;
            };
            match prompt.auth_kind.as_str() {
                "oauth_url" => {
                    if let Some(ref url) = prompt.auth_url {
                        if seen_auth_url.as_deref() != Some(url.as_str()) {
                            seen_auth_url = Some(url.clone());
                            if open_browser {
                                let _ = open_https_url_in_browser(url);
                            }
                            on_event(prompt);
                        }
                    }
                }
                "connected" | "failed" | "disconnected" => {
                    on_event(prompt);
                    break;
                }
                _ => {}
            }
        }
    });

    Ok(initial_prompt)
}

pub(crate) async fn poll_session_prompt(
    sess_proxy: &Proxy<'_>,
    sess_path: &str,
    config_name: &str,
) -> Option<OpenVpn3AuthPrompt> {
    let (major, minor, msg): (u32, u32, String) = sess_proxy.get_property("status").await.ok()?;
    debug!(major, minor, %msg, "OpenVPN3 session status");

    // StatusMajor::SESSION (3) + StatusMinor::SESS_AUTH_URL (22)
    if major == 3 && minor == 22 {
        if let Some(url) = extract_https_url(&msg) {
            return Some(OpenVpn3AuthPrompt {
                session_path: sess_path.to_string(),
                config_name: config_name.to_string(),
                auth_kind: "oauth_url".to_string(),
                auth_url: Some(url),
                message: "Complete OAuth2 authentication in your browser to activate the OpenVPN3 tunnel.".to_string(),
                timestamp: Utc::now(),
            });
        }
    }

    // Also inspect UserInputQueue for ClientAttentionType::CREDENTIALS (1) + ClientAttentionGroup::OPEN_URL (9)
    if let Ok(groups) = sess_proxy
        .call::<_, _, Vec<(u32, u32)>>("UserInputQueueGetTypeGroup", &())
        .await
    {
        for (qt, qg) in groups {
            if qt == 1 && qg == 9 {
                if let Ok(qids) = sess_proxy
                    .call::<_, _, Vec<u32>>("UserInputQueueCheck", &(qt, qg))
                    .await
                {
                    for qid in qids {
                        if let Ok((_, _, _, _, label, _)) = sess_proxy
                            .call::<_, _, (u32, u32, u32, String, String, bool)>(
                                "UserInputQueueFetch",
                                &(qt, qg, qid),
                            )
                            .await
                        {
                            if let Some(url) = extract_https_url(&label).or_else(|| extract_https_url(&msg)) {
                                return Some(OpenVpn3AuthPrompt {
                                    session_path: sess_path.to_string(),
                                    config_name: config_name.to_string(),
                                    auth_kind: "oauth_url".to_string(),
                                    auth_url: Some(url),
                                    message: "Complete OAuth2 authentication in your browser to activate the OpenVPN3 tunnel.".to_string(),
                                    timestamp: Utc::now(),
                                });
                            }
                        }
                    }
                }
            } else if qt == 1 && (qg == 1 || qg == 4 || qg == 5) {
                return Some(OpenVpn3AuthPrompt {
                    session_path: sess_path.to_string(),
                    config_name: config_name.to_string(),
                    auth_kind: "credentials".to_string(),
                    auth_url: None,
                    message: "This OpenVPN3 profile requires interactive credentials (not OAuth2 URL).".to_string(),
                    timestamp: Utc::now(),
                });
            }
        }
    }

    // StatusMajor::CONNECTION (2)
    if major == 2 {
        if minor == 7 {
            return Some(OpenVpn3AuthPrompt {
                session_path: sess_path.to_string(),
                config_name: config_name.to_string(),
                auth_kind: "connected".to_string(),
                auth_url: None,
                message: format!("OpenVPN3 session '{config_name}' connected: {msg}"),
                timestamp: Utc::now(),
            });
        } else if minor == 10 || minor == 11 {
            return Some(OpenVpn3AuthPrompt {
                session_path: sess_path.to_string(),
                config_name: config_name.to_string(),
                auth_kind: "failed".to_string(),
                auth_url: None,
                message: format!("OpenVPN3 connection failed: {msg}"),
                timestamp: Utc::now(),
            });
        } else if minor == 9 {
            return Some(OpenVpn3AuthPrompt {
                session_path: sess_path.to_string(),
                config_name: config_name.to_string(),
                auth_kind: "disconnected".to_string(),
                auth_url: None,
                message: format!("OpenVPN3 session disconnected: {msg}"),
                timestamp: Utc::now(),
            });
        }
    }

    Some(OpenVpn3AuthPrompt {
        session_path: sess_path.to_string(),
        config_name: config_name.to_string(),
        auth_kind: "connecting".to_string(),
        auth_url: None,
        message: if msg.is_empty() {
            "Waiting for OpenVPN3 handshake...".to_string()
        } else {
            msg
        },
        timestamp: Utc::now(),
    })
}

/// Disconnects a user-owned OpenVPN3 session over D-Bus (never touches systemd root units).
pub async fn disconnect_openvpn3_session(config_name: &str) -> SentinelResult<()> {
    let valid_name = validate_ovpn_profile_name(config_name)?;
    let conn = Connection::system()
        .await
        .map_err(|e| SentinelError::Dbus(e.to_string()))?;
    let mgr = Proxy::new(
        &conn,
        "net.openvpn.v3.sessions",
        "/net/openvpn/v3/sessions",
        "net.openvpn.v3.sessions",
    )
    .await
    .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    let paths: Vec<OwnedObjectPath> = mgr
        .call("FetchAvailableSessions", &())
        .await
        .map_err(|e| SentinelError::Dbus(e.to_string()))?;

    let mut disconnected = false;
    for path in paths {
        let Ok(sess) = Proxy::new(
            &conn,
            "net.openvpn.v3.sessions",
            path.as_str(),
            "net.openvpn.v3.sessions",
        )
        .await
        else {
            continue;
        };
        let cfg_name: String = sess.get_property("config_name").await.unwrap_or_default();
        if cfg_name == valid_name {
            sess.call::<_, _, ()>("Disconnect", &())
                .await
                .map_err(|e| SentinelError::Dbus(format!("failed disconnecting session: {e}")))?;
            disconnected = true;
        }
    }

    if !disconnected {
        return Err(SentinelError::NotFound(format!(
            "No active user-owned OpenVPN3 session found for '{valid_name}' (system-managed systemd units require administrator privileges)."
        )));
    }
    Ok(())
}

/// Validates and opens an OAuth2 `https://` URL in the desktop user's browser via `xdg-open`.
pub fn open_https_url_in_browser(url: &str) -> SentinelResult<()> {
    let safe_url = validate_https_url(url)?;
    std::process::Command::new("xdg-open")
        .arg(&safe_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            warn!(%err, "failed launching browser for OpenVPN3 OAuth2 URL");
            SentinelError::Io(err)
        })?;
    Ok(())
}

pub(crate) fn extract_https_url(text: &str) -> Option<String> {
    let idx = text.find("https://")?;
    let slice = &text[idx..];
    let end = slice
        .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '>')
        .unwrap_or(slice.len());
    validate_https_url(&slice[..end]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openvpn3_session_listing() {
        let sample = "-----------------------------------------------------------------------------\nConfig name: corp-vpn\nDevice: tun0\nStatus: Connection, Client connected\n-----------------------------------------------------------------------------\n";
        let list = parse_openvpn3_sessions_output(sample);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "corp-vpn");
        assert_eq!(list[0].provider, "OpenVPN3");
        assert_eq!(list[0].state, "Connected");
        assert_eq!(list[0].interface.as_deref(), Some("tun0"));
    }

    #[test]
    fn parses_systemd_openvpn3_full_unit_and_configs_list() {
        let units = "openvpn.service loaded active exited OpenVPN service\nopenvpn3-session@TIBLE-NEW.service loaded active running OpenVPN 3 Linux - VPN session for TIBLE/NEW\n";
        let parsed = parse_systemd_openvpn3_full(units);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "TIBLE-NEW");
        assert_eq!(parsed[0].provider, "OpenVPN3");
        assert_eq!(parsed[0].state, "Connected");

        let cfgs = "Configuration Name Last used\n---\nTIBLE-NEW 2026-12-02 17:10:30\n";
        let cfg_list = parse_openvpn3_configs_output(cfgs, Some("v27.1"));
        assert_eq!(cfg_list.len(), 1);
        assert_eq!(cfg_list[0].name, "TIBLE-NEW");
        assert_eq!(cfg_list[0].provider, "OpenVPN3");

        assert_eq!(
            extract_https_url("Visit https://openvpn2-auth-oauth2.tible.com/oauth2/start?state=123 to login"),
            Some("https://openvpn2-auth-oauth2.tible.com/oauth2/start?state=123".to_string())
        );
        assert_eq!(extract_https_url("http://not-https.example.com"), None);
    }

    fn parse_systemd_openvpn3_full(units: &str) -> Vec<VpnConnection> {
        parse_systemd_openvpn_units(units, Some("v27.1"))
    }
}
