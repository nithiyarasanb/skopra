use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::debug;

use sentinel_core::{DnsDiagnosisCause, DnsDiagnosticReport, DnsProbeResult, DnsRcode};

/// Non-destructive DNS diagnostics engine distinguishing DNS resolver failure,
/// internet outages, and VPN transition DNS leaks/failures.
pub struct DnsDiagnostics {
    previous_servers: Vec<String>,
}

impl DnsDiagnostics {
    pub fn new() -> Self {
        Self {
            previous_servers: Vec::new(),
        }
    }

    pub async fn run_diagnostics(
        &mut self,
        test_domains: &[String],
        reference_resolvers: &[String],
        timeout_ms: u64,
        vpn_active: bool,
    ) -> DnsDiagnosticReport {
        let (configured_servers, resolver_mode) = read_configured_dns_servers();
        let active_dns_server = configured_servers.first().cloned();

        let server_changed = !self.previous_servers.is_empty()
            && self.previous_servers != configured_servers;
        let previous_servers = self.previous_servers.clone();
        self.previous_servers = configured_servers.clone();

        let probe_timeout = Duration::from_millis(timeout_ms.clamp(300, 10_000));
        let mut probes = Vec::new();

        // Probe configured system resolvers first.
        let primary_servers: Vec<String> = if configured_servers.is_empty() {
            vec!["127.0.0.53".to_string()]
        } else {
            configured_servers.iter().take(2).cloned().collect()
        };

        for srv in &primary_servers {
            for dom in test_domains.iter().take(3) {
                probes.push(probe_dns_udp(srv, dom, probe_timeout).await);
            }
        }

        // Probe reference resolvers on primary domain to isolate local resolver vs upstream failure.
        if let Some(first_domain) = test_domains.first() {
            for ref_srv in reference_resolvers.iter().take(2) {
                if !primary_servers.contains(ref_srv) {
                    probes.push(probe_dns_udp(ref_srv, first_domain, probe_timeout).await);
                }
            }
        }

        let internet_reachable = check_tcp_connectivity(&["1.1.1.1:443", "8.8.8.8:443"], probe_timeout).await;

        let configured_probes: Vec<&DnsProbeResult> = probes
            .iter()
            .filter(|p| primary_servers.contains(&p.server))
            .collect();
        let configured_ok = configured_probes.iter().filter(|p| p.success).count();
        let ref_ok = probes
            .iter()
            .filter(|p| reference_resolvers.contains(&p.server) && p.success)
            .count();

        let dns_healthy = configured_ok > 0 && configured_ok == configured_probes.len();

        let suspected_cause = if dns_healthy {
            DnsDiagnosisCause::Healthy
        } else if !internet_reachable && configured_ok == 0 && ref_ok == 0 {
            DnsDiagnosisCause::InternetDown
        } else if vpn_active && configured_ok == 0 && (ref_ok > 0 || server_changed) {
            DnsDiagnosisCause::VpnTransitionIssue
        } else if configured_ok == 0 {
            DnsDiagnosisCause::DnsFailure
        } else {
            DnsDiagnosisCause::PartialFailure
        };

        let mut recommendations = Vec::new();
        match suspected_cause {
            DnsDiagnosisCause::Healthy => {
                recommendations.push(
                    "All configured DNS resolvers responded normally with NOERROR.".to_string(),
                );
            }
            DnsDiagnosisCause::InternetDown => {
                recommendations.push(
                    "Both DNS queries and direct TCP probes (1.1.1.1:443, 8.8.8.8:443) failed — upstream network/internet appears unreachable rather than an isolated DNS fault.".to_string(),
                );
            }
            DnsDiagnosisCause::VpnTransitionIssue => {
                recommendations.push(
                    "VPN tunnel is active and configured DNS failed while direct/reference checks suggest a stale or split-DNS transition. Inspect `resolvectl status` or reconnect the VPN profile manually (Ubuntu Sentinel never alters DNS automatically).".to_string(),
                );
            }
            DnsDiagnosisCause::DnsFailure => {
                recommendations.push(
                    "Configured DNS servers failed while direct IP connectivity succeeded. Check systemd-resolved (`systemctl status systemd-resolved`) or upstream router DNS.".to_string(),
                );
            }
            DnsDiagnosisCause::PartialFailure => {
                recommendations.push(
                    "Some DNS queries returned errors (NXDOMAIN/SERVFAIL/REFUSED/Timeout). Review the probe matrix below for the failing resolver or domain.".to_string(),
                );
            }
        }

        if server_changed {
            recommendations.push(format!(
                "DNS server list changed from [{}] to [{}].",
                previous_servers.join(", "),
                configured_servers.join(", ")
            ));
        }

        DnsDiagnosticReport {
            timestamp: Utc::now(),
            configured_servers,
            active_dns_server,
            resolver_mode,
            server_changed,
            previous_servers,
            internet_reachable,
            dns_healthy,
            vpn_active,
            suspected_cause,
            probes,
            recommendations,
        }
    }
}

impl Default for DnsDiagnostics {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads active DNS servers from `/etc/resolv.conf` and `systemd-resolved` (`/run/systemd/resolve/resolv.conf` or `resolvectl`).
pub fn read_configured_dns_servers() -> (Vec<String>, String) {
    let mut servers = Vec::new();
    let mut mode = "resolv.conf".to_string();

    if let Ok(stub) = fs::read_to_string("/run/systemd/resolve/resolv.conf") {
        mode = "systemd-resolved".to_string();
        for line in stub.lines() {
            if let Some(ip) = parse_nameserver_line(line) {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    }

    if servers.is_empty() {
        if let Ok(content) = fs::read_to_string("/etc/resolv.conf") {
            for line in content.lines() {
                if let Some(ip) = parse_nameserver_line(line) {
                    if ip == "127.0.0.53" {
                        mode = "systemd-resolved-stub".to_string();
                    }
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }

    (servers, mode)
}

fn parse_nameserver_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || trimmed.is_empty() {
        return None;
    }
    let rest = trimmed.strip_prefix("nameserver")?.trim();
    let token = rest.split_whitespace().next()?;
    if token.parse::<IpAddr>().is_ok() {
        Some(token.to_string())
    } else {
        None
    }
}

async fn check_tcp_connectivity(addrs: &[&str], probe_timeout: Duration) -> bool {
    for addr in addrs {
        if let Ok(Ok(_)) = timeout(probe_timeout, TcpStream::connect(addr)).await {
            return true;
        }
    }
    false
}

/// Sends a pure RFC 1035 A-record UDP query to `server_ip:53` and parses RCODE + A answers.
pub async fn probe_dns_udp(
    server_ip: &str,
    domain: &str,
    probe_timeout: Duration,
) -> DnsProbeResult {
    let addr: SocketAddr = match server_ip.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, 53),
        Err(err) => {
            return DnsProbeResult {
                id: None,
                timestamp: Utc::now(),
                server: server_ip.to_string(),
                domain: domain.to_string(),
                rcode: DnsRcode::NetworkError,
                latency_ms: 0.0,
                resolved_ips: Vec::new(),
                success: false,
                error_detail: Some(format!("invalid DNS server IP: {err}")),
            };
        }
    };

    let tx_id: u16 = ((Utc::now().timestamp_subsec_nanos() ^ 0xA55A) & 0xFFFF) as u16;
    let packet = build_dns_query(tx_id, domain);
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };

    let start = Instant::now();
    let result = timeout(probe_timeout, async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(&packet).await?;
        let mut buf = [0u8; 512];
        let len = sock.recv(&mut buf).await?;
        Ok::<Vec<u8>, std::io::Error>(buf[..len].to_vec())
    })
    .await;

    let latency_ms = start.elapsed().as_secs_f64() * 1000.0;

    match result {
        Err(_) => DnsProbeResult {
            id: None,
            timestamp: Utc::now(),
            server: server_ip.to_string(),
            domain: domain.to_string(),
            rcode: DnsRcode::Timeout,
            latency_ms,
            resolved_ips: Vec::new(),
            success: false,
            error_detail: Some("DNS query timed out".to_string()),
        },
        Ok(Err(err)) => DnsProbeResult {
            id: None,
            timestamp: Utc::now(),
            server: server_ip.to_string(),
            domain: domain.to_string(),
            rcode: DnsRcode::NetworkError,
            latency_ms,
            resolved_ips: Vec::new(),
            success: false,
            error_detail: Some(err.to_string()),
        },
        Ok(Ok(resp)) => match parse_dns_response(&resp, tx_id) {
            Ok((rcode, ips)) => {
                let success = rcode == DnsRcode::NoError;
                debug!(server_ip, domain, ?rcode, latency_ms, "DNS probe completed");
                DnsProbeResult {
                    id: None,
                    timestamp: Utc::now(),
                    server: server_ip.to_string(),
                    domain: domain.to_string(),
                    rcode,
                    latency_ms,
                    resolved_ips: ips,
                    success,
                    error_detail: if success {
                        None
                    } else {
                        Some(format!("DNS returned {}", rcode.as_str()))
                    },
                }
            }
            Err(detail) => DnsProbeResult {
                id: None,
                timestamp: Utc::now(),
                server: server_ip.to_string(),
                domain: domain.to_string(),
                rcode: DnsRcode::FormErr,
                latency_ms,
                resolved_ips: Vec::new(),
                success: false,
                error_detail: Some(detail),
            },
        },
    }
}

/// Builds a standard recursive A-record DNS wire query packet.
pub fn build_dns_query(tx_id: u16, domain: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
    }
    buf.push(0); // Root terminator
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    buf
}

/// Parses DNS response RCODE and A-record IPv4 addresses.
pub fn parse_dns_response(pkt: &[u8], expected_tx_id: u16) -> Result<(DnsRcode, Vec<String>), String> {
    if pkt.len() < 12 {
        return Err("truncated DNS header".to_string());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err("mismatched DNS transaction ID".to_string());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = DnsRcode::from_code(flags & 0x000F);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated question section".to_string());
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            break;
        }
        if rtype == 1 && rdlength == 4 {
            ips.push(format!("{}.{}.{}.{}", pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]));
        }
        pos += rdlength;
    }

    Ok((rcode, ips))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0;
    loop {
        if pos >= pkt.len() {
            return Err("truncated DNS name".to_string());
        }
        let len = pkt[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("truncated DNS compression pointer".to_string());
            }
            return Ok(pos + 2);
        }
        if len == 0 {
            return Ok(pos + 1);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 64 {
            return Err("DNS name label loop".to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_nxdomain_servfail_refused_and_noerror_over_udp() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for rcode in [0u8, 2u8, 3u8, 5u8] {
                let (len, peer) = sock.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81; // QR=1, RD=1
                resp[3] = 0x80 | rcode; // RA=1 + rcode
                if rcode == 0 {
                    // Add 1 A record answer pointing to 93.184.216.34
                    resp[6] = 0;
                    resp[7] = 1;
                    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
                }
                sock.send_to(&resp, peer).await.unwrap();
            }
        });

        let timeout_dur = Duration::from_secs(2);
        let probe_one = |domain: &'static str| async move {
            let tx_id = 0x1234u16;
            let pkt = build_dns_query(tx_id, domain);
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(addr).await.unwrap();
            client.send(&pkt).await.unwrap();
            let mut buf = [0u8; 512];
            let len = client.recv(&mut buf).await.unwrap();
            parse_dns_response(&buf[..len], tx_id).unwrap()
        };

        let (r0, ips) = probe_one("example.com").await;
        assert_eq!(r0, DnsRcode::NoError);
        assert_eq!(ips, vec!["93.184.216.34"]);

        let (r2, _) = probe_one("servfail.test").await;
        assert_eq!(r2, DnsRcode::ServFail);

        let (r3, _) = probe_one("missing.test").await;
        assert_eq!(r3, DnsRcode::NxDomain);

        let (r5, _) = probe_one("refused.test").await;
        assert_eq!(r5, DnsRcode::Refused);

        let _ = timeout_dur;
        server.await.unwrap();
    }
}
