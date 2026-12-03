use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use futures::TryStreamExt;
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlags, State};
use netlink_packet_route::route::{RouteAddress, RouteAttribute};
use rtnetlink::{new_connection, RouteMessageBuilder};
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{debug, warn};

use sentinel_core::validation::validate_target_host;
use sentinel_core::{
    NetworkEvent, NetworkInterfaceInfo, NetworkInterfaceKind, NetworkPingStats,
    NetworkRouteSummary, NetworkSnapshot,
};

use crate::vpn::collect_vpn_connections;
use crate::wifi::collect_wifi_status;

#[derive(Debug, Clone, Copy)]
struct NetDevSample {
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Collects interface state, IPv4/IPv6 addresses, default gateway via rtnetlink,
/// throughput via `/proc/net/dev`, latency/packet loss, Wi-Fi, and VPN status.
pub struct NetworkCollector {
    prev_dev: HashMap<String, NetDevSample>,
    prev_ts: Option<Instant>,
    prev_ips: HashMap<String, Vec<String>>,
    prev_gateway: Option<String>,
    prev_wifi_connected: Option<bool>,
    prev_vpn_states: HashMap<String, String>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self {
            prev_dev: HashMap::new(),
            prev_ts: None,
            prev_ips: HashMap::new(),
            prev_gateway: None,
            prev_wifi_connected: None,
            prev_vpn_states: HashMap::new(),
        }
    }

    pub fn reset_baselines(&mut self) {
        self.prev_dev.clear();
        self.prev_ts = None;
    }

    /// Collects network snapshot plus aggregate `(rx_bps, tx_bps)` and any detected transition events.
    pub async fn collect(
        &mut self,
        ping_targets: &[String],
    ) -> (NetworkSnapshot, f64, f64, Vec<NetworkEvent>) {
        let now = Instant::now();
        let dt = self
            .prev_ts
            .map(|t| now.duration_since(t).as_secs_f64())
            .filter(|&s| s >= 0.1);

        let rt = query_rtnetlink().await;
        let proc_devs = procfs::net::dev_status().unwrap_or_default();

        let mut total_rx_bps = 0.0;
        let mut total_tx_bps = 0.0;
        let mut new_dev_samples = HashMap::new();
        let mut interfaces = Vec::new();
        let mut events = Vec::new();

        for (ifname, link) in &rt.links {
            let dev_stat = proc_devs.get(ifname);
            let rx_bytes = dev_stat.map(|d| d.recv_bytes).unwrap_or(0);
            let tx_bytes = dev_stat.map(|d| d.sent_bytes).unwrap_or(0);
            let rx_packets = dev_stat.map(|d| d.recv_packets).unwrap_or(0);
            let tx_packets = dev_stat.map(|d| d.sent_packets).unwrap_or(0);
            let rx_errors = dev_stat.map(|d| d.recv_errs).unwrap_or(0);
            let tx_errors = dev_stat.map(|d| d.sent_errs).unwrap_or(0);
            let rx_drops = dev_stat.map(|d| d.recv_drop).unwrap_or(0);
            let tx_drops = dev_stat.map(|d| d.sent_drop).unwrap_or(0);

            let (rx_rate_bps, tx_rate_bps) = match (dt, self.prev_dev.get(ifname)) {
                (Some(secs), Some(prev)) => (
                    rx_bytes.saturating_sub(prev.rx_bytes) as f64 / secs,
                    tx_bytes.saturating_sub(prev.tx_bytes) as f64 / secs,
                ),
                _ => (0.0, 0.0),
            };

            if ifname != "lo" && !ifname.starts_with("veth") && !ifname.starts_with("br-") && !ifname.starts_with("docker") {
                total_rx_bps += rx_rate_bps;
                total_tx_bps += tx_rate_bps;
            }

            new_dev_samples.insert(ifname.clone(), NetDevSample { rx_bytes, tx_bytes });

            let is_wireless = Path::new(&format!("/sys/class/net/{ifname}/wireless")).exists();
            let is_vpn = ifname.starts_with("tun")
                || ifname.starts_with("tap")
                || ifname.starts_with("wg")
                || ifname.starts_with("ppp");
            let has_bridge_sysfs = Path::new(&format!("/sys/class/net/{ifname}/bridge")).exists();
            let has_device_sysfs = Path::new(&format!("/sys/class/net/{ifname}/device")).exists();
            let kind = classify_interface_kind(
                ifname,
                is_wireless,
                is_vpn,
                has_bridge_sysfs,
                has_device_sysfs,
            );
            let master = read_interface_master(ifname);

            let ipv4_addrs = link.ipv4.clone();
            if let Some(prev_v4) = self.prev_ips.get(ifname) {
                if prev_v4 != &ipv4_addrs && ifname != "lo" {
                    events.push(NetworkEvent {
                        id: None,
                        timestamp: Utc::now(),
                        event_type: "IpChanged".to_string(),
                        interface: Some(ifname.clone()),
                        summary: format!("IPv4 changed on {ifname}"),
                        details: format!("prev={prev_v4:?}, now={ipv4_addrs:?}"),
                    });
                }
            }
            self.prev_ips.insert(ifname.clone(), ipv4_addrs.clone());

            interfaces.push(NetworkInterfaceInfo {
                name: ifname.clone(),
                oper_state: link.oper_state.clone(),
                mac: link.mac.clone(),
                ipv4_addrs,
                ipv6_addrs: link.ipv6.clone(),
                mtu: link.mtu,
                is_wireless,
                is_vpn,
                kind,
                master,
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
                rx_errors,
                tx_errors,
                rx_drops,
                tx_drops,
                rx_rate_bps,
                tx_rate_bps,
            });
        }

        interfaces.sort_by(|a, b| a.name.cmp(&b.name));
        self.prev_dev = new_dev_samples;
        self.prev_ts = Some(now);

        if let Some(ref prev_gw) = self.prev_gateway {
            if rt.default_gateway.as_ref() != Some(prev_gw) {
                events.push(NetworkEvent {
                    id: None,
                    timestamp: Utc::now(),
                    event_type: "GatewayChanged".to_string(),
                    interface: rt.default_interface.clone(),
                    summary: format!(
                        "Default gateway changed from {} to {}",
                        prev_gw,
                        rt.default_gateway.as_deref().unwrap_or("none")
                    ),
                    details: format!("interface={}", rt.default_interface.as_deref().unwrap_or("none")),
                });
            }
        }
        self.prev_gateway = rt.default_gateway.clone();

        let (wifi, nm_connectivity, vpn_connections) = tokio::join!(
            collect_wifi_status(),
            query_nm_connectivity(),
            collect_vpn_connections(&interfaces),
        );

        if let Some(prev_w) = self.prev_wifi_connected {
            if prev_w != wifi.connected && wifi.available {
                events.push(NetworkEvent {
                    id: None,
                    timestamp: Utc::now(),
                    event_type: if wifi.connected {
                        "WifiConnected".to_string()
                    } else {
                        "WifiDisconnected".to_string()
                    },
                    interface: wifi.interface.clone(),
                    summary: if wifi.connected {
                        format!("Wi-Fi connected to {}", wifi.ssid.as_deref().unwrap_or("network"))
                    } else {
                        "Wi-Fi disconnected".to_string()
                    },
                    details: wifi.link_state.clone(),
                });
            }
        }
        self.prev_wifi_connected = Some(wifi.connected);

        for vpn in &vpn_connections {
            let prev = self.prev_vpn_states.get(&vpn.name).cloned();
            if prev.as_deref() != Some(vpn.state.as_str()) && prev.is_some() {
                events.push(NetworkEvent {
                    id: None,
                    timestamp: Utc::now(),
                    event_type: if vpn.state.eq_ignore_ascii_case("Connected") {
                        "VpnConnected".to_string()
                    } else if vpn.state.eq_ignore_ascii_case("Error") {
                        "VpnFailed".to_string()
                    } else {
                        "VpnDisconnected".to_string()
                    },
                    interface: vpn.interface.clone(),
                    summary: format!("VPN '{}' transitioned to {}", vpn.name, vpn.state),
                    details: vpn.details.clone(),
                });
            }
            self.prev_vpn_states.insert(vpn.name.clone(), vpn.state.clone());
        }

        let mut ping_stats = Vec::new();
        for target in ping_targets.iter().take(2) {
            if validate_target_host(target).is_ok() {
                ping_stats.push(measure_ping(target).await);
            }
        }

        let (listening_tcp_count, listening_udp_count) = collect_listening_socket_counts();

        let snapshot = NetworkSnapshot {
            timestamp: Utc::now(),
            interfaces,
            default_gateway: rt.default_gateway,
            default_interface: rt.default_interface,
            nm_connectivity,
            wifi,
            vpn_connections,
            ping_stats,
            routes: rt.routes,
            listening_tcp_count,
            listening_udp_count,
        };

        (snapshot, total_rx_bps, total_tx_bps, events)
    }
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct RtLinkData {
    oper_state: String,
    mac: Option<String>,
    mtu: u32,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

#[derive(Default)]
struct RtSnapshot {
    links: HashMap<String, RtLinkData>,
    default_gateway: Option<String>,
    default_interface: Option<String>,
    routes: Vec<NetworkRouteSummary>,
}

/// Pure classifier mapping kernel interface sysfs & naming hints to logical interface roles.
pub fn classify_interface_kind(
    ifname: &str,
    is_wireless: bool,
    is_vpn: bool,
    has_bridge_sysfs: bool,
    has_device_sysfs: bool,
) -> NetworkInterfaceKind {
    if ifname == "lo" {
        return NetworkInterfaceKind::Loopback;
    }
    if is_vpn {
        return NetworkInterfaceKind::Vpn;
    }
    if is_wireless {
        return NetworkInterfaceKind::Wifi;
    }
    if ifname.starts_with("veth") {
        return NetworkInterfaceKind::Veth;
    }
    if has_bridge_sysfs
        || ifname == "docker0"
        || ifname.starts_with("br-")
        || ifname.starts_with("virbr")
    {
        return NetworkInterfaceKind::Bridge;
    }
    if has_device_sysfs || ifname.starts_with("en") || ifname.starts_with("eth") {
        return NetworkInterfaceKind::Ethernet;
    }
    NetworkInterfaceKind::Virtual
}

fn read_interface_master(ifname: &str) -> Option<String> {
    let target = std::fs::read_link(format!("/sys/class/net/{ifname}/master")).ok()?;
    target
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
}

fn collect_listening_socket_counts() -> (Option<u32>, Option<u32>) {
    let tcp_v4 = procfs::net::tcp()
        .ok()
        .map(|list| {
            list.into_iter()
                .filter(|s| s.state == procfs::net::TcpState::Listen)
                .count() as u32
        });
    let tcp_v6 = procfs::net::tcp6()
        .ok()
        .map(|list| {
            list.into_iter()
                .filter(|s| s.state == procfs::net::TcpState::Listen)
                .count() as u32
        });
    let tcp_total = match (tcp_v4, tcp_v6) {
        (Some(a), Some(b)) => Some(a + b),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let udp_v4 = procfs::net::udp().ok().map(|l| l.len() as u32);
    let udp_v6 = procfs::net::udp6().ok().map(|l| l.len() as u32);
    let udp_total = match (udp_v4, udp_v6) {
        (Some(a), Some(b)) => Some(a + b),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    (tcp_total, udp_total)
}

async fn query_rtnetlink() -> RtSnapshot {
    let mut out = RtSnapshot::default();
    let (connection, handle, _) = match new_connection() {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "failed opening rtnetlink socket");
            return out;
        }
    };
    let conn_task = tokio::spawn(connection);

    let mut index_to_name: HashMap<u32, String> = HashMap::new();
    let mut links = handle.link().get().execute();
    while let Ok(Some(msg)) = links.try_next().await {
        let idx = msg.header.index;
        let mut name = format!("if{idx}");
        let mut oper = if msg.header.flags.contains(LinkFlags::Up) {
            "up".to_string()
        } else {
            "down".to_string()
        };
        let mut mac = None;
        let mut mtu = 0u32;

        for attr in msg.attributes {
            match attr {
                LinkAttribute::IfName(n) => name = n,
                LinkAttribute::OperState(s) => {
                    oper = match s {
                        State::Up => "up",
                        State::Down => "down",
                        State::LowerLayerDown => "lower-down",
                        State::Dormant => "dormant",
                        State::Unknown if msg.header.flags.contains(LinkFlags::Up) => "up",
                        _ => "unknown",
                    }
                    .to_string();
                }
                LinkAttribute::Address(bytes) if bytes.len() == 6 => {
                    mac = Some(format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                    ));
                }
                LinkAttribute::Mtu(m) => mtu = m,
                _ => {}
            }
        }
        index_to_name.insert(idx, name.clone());
        out.links.insert(
            name,
            RtLinkData {
                oper_state: oper,
                mac,
                mtu,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            },
        );
    }

    let mut addrs = handle.address().get().execute();
    while let Ok(Some(msg)) = addrs.try_next().await {
        let idx = msg.header.index;
        let Some(name) = index_to_name.get(&idx) else {
            continue;
        };
        let Some(link) = out.links.get_mut(name) else {
            continue;
        };
        let prefix = msg.header.prefix_len;
        for attr in msg.attributes {
            if let AddressAttribute::Address(ip) = attr {
                let formatted = format!("{ip}/{prefix}");
                match ip {
                    IpAddr::V4(_) => {
                        if !link.ipv4.contains(&formatted) {
                            link.ipv4.push(formatted);
                        }
                    }
                    IpAddr::V6(_) => {
                        if !link.ipv6.contains(&formatted) {
                            link.ipv6.push(formatted);
                        }
                    }
                }
            }
        }
    }

    let route_query = RouteMessageBuilder::<Ipv4Addr>::new().build();
    let mut routes = handle.route().get(route_query).execute();
    while let Ok(Some(msg)) = routes.try_next().await {
        // Keep main routing table entries (table 254), skipping kernel local/broadcast tables.
        if msg.header.table != 254 {
            continue;
        }
        let prefix_len = msg.header.destination_prefix_length;
        let mut dst_ip: Option<Ipv4Addr> = None;
        let mut gw = None;
        let mut oif = None;
        let mut metric = None;
        for attr in msg.attributes {
            match attr {
                RouteAttribute::Destination(RouteAddress::Inet(ip)) => dst_ip = Some(ip),
                RouteAttribute::Gateway(RouteAddress::Inet(ip)) => gw = Some(ip.to_string()),
                RouteAttribute::Oif(idx) => oif = index_to_name.get(&idx).cloned(),
                RouteAttribute::Priority(m) => metric = Some(m),
                _ => {}
            }
        }
        if prefix_len == 0 && gw.is_some() && out.default_gateway.is_none() {
            out.default_gateway = gw.clone();
            out.default_interface = oif.clone();
        }
        if out.routes.len() < 64 {
            if let Some(iface) = oif {
                let destination = if prefix_len == 0 {
                    "default".to_string()
                } else if let Some(ip) = dst_ip {
                    format!("{ip}/{prefix_len}")
                } else {
                    continue;
                };
                out.routes.push(NetworkRouteSummary {
                    destination,
                    gateway: gw,
                    interface: iface,
                    metric,
                });
            }
        }
    }

    conn_task.abort();
    debug!(interfaces = out.links.len(), gw = ?out.default_gateway, "rtnetlink poll finished");
    out
}

async fn query_nm_connectivity() -> String {
    let Ok(conn) = zbus::Connection::system().await else {
        return "unknown".to_string();
    };
    let Ok(proxy) = zbus::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    )
    .await
    else {
        return "unknown".to_string();
    };
    let state: u32 = proxy.get_property("Connectivity").await.unwrap_or(0);
    match state {
        4 => "full".to_string(),
        3 => "limited".to_string(),
        2 => "portal".to_string(),
        1 => "none".to_string(),
        _ => "unknown".to_string(),
    }
}

async fn measure_ping(target: &str) -> NetworkPingStats {
    let res = timeout(
        Duration::from_secs(4),
        Command::new("ping")
            .args(["-n", "-c", "2", "-W", "1", target])
            .output(),
    )
    .await;

    if let Ok(Ok(output)) = res {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return parse_ping_output(target, &stdout);
    }

    NetworkPingStats {
        target: target.to_string(),
        transmitted: 2,
        received: 0,
        packet_loss_pct: 100.0,
        avg_latency_ms: None,
        min_latency_ms: None,
        max_latency_ms: None,
    }
}

pub fn parse_ping_output(target: &str, stdout: &str) -> NetworkPingStats {
    let mut transmitted = 2u32;
    let mut received = 0u32;
    let mut loss = 100.0f64;
    let mut min_ms = None;
    let mut avg_ms = None;
    let mut max_ms = None;

    for line in stdout.lines() {
        if line.contains("packets transmitted") {
            let parts: Vec<&str> = line.split(',').collect();
            if let Some(tx_part) = parts.first() {
                if let Some(n) = tx_part.split_whitespace().next().and_then(|s| s.parse().ok()) {
                    transmitted = n;
                }
            }
            if let Some(rx_part) = parts.get(1) {
                if let Some(n) = rx_part.split_whitespace().next().and_then(|s| s.parse().ok()) {
                    received = n;
                }
            }
            if let Some(loss_part) = parts.iter().find(|p| p.contains("packet loss")) {
                if let Some(pct_tok) = loss_part.split('%').next() {
                    if let Some(num) = pct_tok.split_whitespace().last().and_then(|s| s.parse::<f64>().ok()) {
                        loss = num;
                    }
                }
            }
        } else if line.contains("rtt ") || line.contains("round-trip ") {
            if let Some((_, vals)) = line.split_once('=') {
                let nums: Vec<f64> = vals
                    .trim()
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split('/')
                    .filter_map(|s| s.parse::<f64>().ok())
                    .collect();
                if nums.len() >= 3 {
                    min_ms = Some(nums[0]);
                    avg_ms = Some(nums[1]);
                    max_ms = Some(nums[2]);
                }
            }
        }
    }

    NetworkPingStats {
        target: target.to_string(),
        transmitted,
        received,
        packet_loss_pct: loss,
        avg_latency_ms: avg_ms,
        min_latency_ms: min_ms,
        max_latency_ms: max_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rtnetlink_returns_loopback_interface() {
        let rt = query_rtnetlink().await;
        assert!(rt.links.contains_key("lo"), "expected loopback interface from rtnetlink");
    }

    #[test]
    fn classifies_linux_interfaces_and_bridges() {
        assert_eq!(
            classify_interface_kind("lo", false, false, false, false),
            NetworkInterfaceKind::Loopback
        );
        assert_eq!(
            classify_interface_kind("wlo1", true, false, false, true),
            NetworkInterfaceKind::Wifi
        );
        assert_eq!(
            classify_interface_kind("tun0", false, true, false, false),
            NetworkInterfaceKind::Vpn
        );
        assert_eq!(
            classify_interface_kind("docker0", false, false, true, false),
            NetworkInterfaceKind::Bridge
        );
        assert_eq!(
            classify_interface_kind("br-b2cebbe55210", false, false, true, false),
            NetworkInterfaceKind::Bridge
        );
        assert_eq!(
            classify_interface_kind("veth3a9f1", false, false, false, false),
            NetworkInterfaceKind::Veth
        );
        assert_eq!(
            classify_interface_kind("enp3s0", false, false, false, true),
            NetworkInterfaceKind::Ethernet
        );
    }

    #[test]
    fn parses_linux_ping_output() {
        let sample = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\n--- 1.1.1.1 ping statistics ---\n2 packets transmitted, 2 received, 0% packet loss, time 1001ms\nrtt min/avg/max/mdev = 9.123/10.456/11.789/1.333 ms\n";
        let stats = parse_ping_output("1.1.1.1", sample);
        assert_eq!(stats.transmitted, 2);
        assert_eq!(stats.received, 2);
        assert_eq!(stats.packet_loss_pct, 0.0);
        assert_eq!(stats.avg_latency_ms, Some(10.456));
    }
}
