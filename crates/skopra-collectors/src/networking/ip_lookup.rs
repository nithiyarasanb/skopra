use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::debug;

use skopra_core::validation::validate_ip;
use skopra_core::{IpLookupRecord, SkopraResult};

/// Classifies an IP address offline without making network requests.
pub fn classify_ip_scope(ip: IpAddr) -> (bool, &'static str) {
    match ip {
        IpAddr::V4(v4) => classify_ipv4_scope(v4),
        IpAddr::V6(v6) => classify_ipv6_scope(v6),
    }
}

fn classify_ipv4_scope(ip: Ipv4Addr) -> (bool, &'static str) {
    let o = ip.octets();
    if ip.is_loopback() {
        return (true, "Loopback");
    }
    if ip.is_private() {
        return (true, "Private LAN");
    }
    if ip.is_link_local() {
        return (true, "Link-Local");
    }
    if ip.is_multicast() {
        return (true, "Multicast");
    }
    if ip.is_broadcast() || ip.is_unspecified() {
        return (true, "Reserved");
    }
    // RFC 6598 CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return (true, "CGNAT");
    }
    // Documentation prefixes 192.0.2/24, 198.51.100/24, 203.0.113/24
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return (true, "Documentation");
    }
    (false, "Public")
}

fn classify_ipv6_scope(ip: Ipv6Addr) -> (bool, &'static str) {
    let seg = ip.segments();
    if ip.is_loopback() {
        return (true, "Loopback");
    }
    if ip.is_unspecified() {
        return (true, "Reserved");
    }
    if ip.is_multicast() {
        return (true, "Multicast");
    }
    if (seg[0] & 0xfe00) == 0xfc00 {
        return (true, "Unique Local");
    }
    if (seg[0] & 0xffc0) == 0xfe80 {
        return (true, "Link-Local");
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return (true, "Documentation");
    }
    (false, "Public")
}

/// Performs bounded IP enrichment honoring privacy mode (`local-only` | `dns-asn-only` | `hybrid`).
pub async fn perform_ip_lookup(
    raw_ip: &str,
    mode: &str,
    cache_hours: u32,
) -> SkopraResult<IpLookupRecord> {
    let ip = validate_ip(raw_ip)?;
    let (is_private, scope) = classify_ip_scope(ip);
    let now = Utc::now();
    let expires_at = now + chrono::Duration::hours(i64::from(cache_hours.clamp(1, 720)));
    let ip_version = if ip.is_ipv4() { 4 } else { 6 };

    let mut rec = IpLookupRecord {
        ip: ip.to_string(),
        ip_version,
        is_private,
        scope: scope.to_string(),
        rdns: None,
        asn: None,
        org: None,
        isp: None,
        country_code: None,
        country: None,
        region: None,
        city: None,
        cidr: None,
        source: "local-cidr".to_string(),
        looked_up_at: now,
        expires_at,
    };

    let norm_mode = mode.trim().to_ascii_lowercase();
    // Never leak private/LAN/loopback/reserved IPs to external APIs.
    if is_private {
        if norm_mode != "local-only" {
            // Optional local mDNS / resolver PTR check for LAN devices cleanly over local resolver.
            rec.rdns = query_ptr_record(ip, "127.0.0.53:53", Duration::from_millis(600)).await;
        }
        return Ok(rec);
    }

    if norm_mode == "local-only" {
        return Ok(rec);
    }

    // DNS PTR + Team Cymru DNS ASN + ORG lookup (UDP/53)
    rec.rdns = query_ptr_record(ip, "1.1.1.1:53", Duration::from_millis(1200)).await;
    if let Some((asn, cidr, cc)) = query_cymru_origin(ip, Duration::from_millis(1500)).await {
        rec.asn = Some(asn.clone());
        rec.cidr = Some(cidr);
        if !cc.is_empty() {
            rec.country_code = Some(cc);
        }
        rec.source = "cymru-dns+ptr".to_string();
        if let Some(as_org) = query_cymru_as_name(&asn, Duration::from_millis(1200)).await {
            rec.org = Some(as_org);
        }
    }

    if norm_mode == "hybrid" {
        if let Some(geo) = fetch_ipwho_geo(&rec.ip).await {
            if geo.country_code.is_some() {
                rec.country_code = geo.country_code;
            }
            if geo.country.is_some() {
                rec.country = geo.country;
            }
            if geo.region.is_some() {
                rec.region = geo.region;
            }
            if geo.city.is_some() {
                rec.city = geo.city;
            }
            if let Some(conn) = geo.connection {
                if rec.asn.is_none() {
                    if let Some(asn_num) = conn.asn {
                        rec.asn = Some(format!("AS{asn_num}"));
                    }
                }
                if rec.org.is_none() {
                    rec.org = conn.org.filter(|s| !s.is_empty());
                }
                rec.isp = conn.isp.filter(|s| !s.is_empty());
            }
            rec.source = "ipwho+cymru".to_string();
        }
    }

    Ok(rec)
}

#[derive(Debug, Deserialize)]
struct IpWhoConnection {
    asn: Option<u64>,
    org: Option<String>,
    isp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpWhoResponse {
    success: Option<bool>,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    connection: Option<IpWhoConnection>,
}

async fn fetch_ipwho_geo(ip: &str) -> Option<IpWhoResponse> {
    let client = Client::builder()
        .timeout(Duration::from_millis(2800))
        .user_agent("Skopra-Observability/0.1")
        .build()
        .ok()?;
    let url = format!("https://ipwho.is/{ip}");
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let parsed: IpWhoResponse = resp.json().await.ok()?;
    if parsed.success == Some(false) {
        return None;
    }
    Some(parsed)
}

fn reverse_dns_name(ip: IpAddr, suffix: &str) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{}", o[3], o[2], o[1], o[0], suffix)
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.{}", nibbles.join("."), suffix)
        }
    }
}

async fn query_ptr_record(ip: IpAddr, server: &str, dur: Duration) -> Option<String> {
    let domain = match ip {
        IpAddr::V4(_) => reverse_dns_name(ip, "in-addr.arpa"),
        IpAddr::V6(_) => reverse_dns_name(ip, "ip6.arpa"),
    };
    let pkt = query_dns_raw(server, &domain, 12, dur).await?; // QTYPE PTR = 12
    parse_first_ptr_answer(&pkt)
}

async fn query_cymru_origin(ip: IpAddr, dur: Duration) -> Option<(String, String, String)> {
    let domain = match ip {
        IpAddr::V4(_) => reverse_dns_name(ip, "origin.asn.cymru.com"),
        IpAddr::V6(_) => reverse_dns_name(ip, "origin6.asn.cymru.com"),
    };
    let pkt = query_dns_raw("1.1.1.1:53", &domain, 16, dur).await?; // QTYPE TXT = 16
    let txt = parse_first_txt_answer(&pkt)?;
    parse_cymru_origin_txt(&txt)
}

async fn query_cymru_as_name(asn: &str, dur: Duration) -> Option<String> {
    let clean = asn.trim().trim_start_matches("AS");
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let domain = format!("AS{clean}.asn.cymru.com");
    let pkt = query_dns_raw("1.1.1.1:53", &domain, 16, dur).await?;
    let txt = parse_first_txt_answer(&pkt)?;
    // Example: "15169 | US | arin | 2000-03-30 | GOOGLE, US"
    let last = txt.split('|').nth(4)?.trim();
    if last.is_empty() {
        None
    } else {
        Some(last.to_string())
    }
}

pub fn parse_cymru_origin_txt(txt: &str) -> Option<(String, String, String)> {
    // Example: "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
    let parts: Vec<&str> = txt.split('|').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let first_asn = parts[0].split_whitespace().next()?.trim();
    if first_asn.is_empty() || !first_asn.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let asn = format!("AS{first_asn}");
    let cidr = parts[1].to_string();
    let cc = parts[2].to_ascii_uppercase();
    Some((asn, cidr, cc))
}

async fn query_dns_raw(server: &str, domain: &str, qtype: u16, dur: Duration) -> Option<Vec<u8>> {
    let addr: SocketAddr = server.parse().ok()?;
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    let query = build_dns_query(0x736b, domain, qtype);
    if timeout(dur, sock.send_to(&query, addr)).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 1024];
    let n = match timeout(dur, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => n,
        Err(_) | Ok(Err(_)) => return None,
    };
    debug!(%domain, qtype, bytes = n, "DNS IP enrichment reply");
    Some(buf[..n].to_vec())
}

fn build_dns_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

fn skip_dns_name(pkt: &[u8], mut idx: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if idx >= pkt.len() || jumps > 12 {
            return None;
        }
        let len = pkt[idx];
        if len & 0xc0 == 0xc0 {
            return Some(idx + 2);
        }
        if len == 0 {
            return Some(idx + 1);
        }
        idx += 1 + usize::from(len);
        jumps += 1;
    }
}

fn read_dns_name(pkt: &[u8], mut idx: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut hops = 0;
    while idx < pkt.len() && hops < 24 {
        let len = pkt[idx];
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            if idx + 1 >= pkt.len() {
                return None;
            }
            let offset = (usize::from(len & 0x3f) << 8) | usize::from(pkt[idx + 1]);
            idx = offset;
            jumped = true;
            hops += 1;
            continue;
        }
        let start = idx + 1;
        let end = start + usize::from(len);
        if end > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[start..end]).to_string());
        idx = end;
        if !jumped {
            hops += 1;
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn parse_first_txt_answer(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    let mut idx = 12;
    for _ in 0..qdcount {
        idx = skip_dns_name(pkt, idx)?;
        idx = idx.checked_add(4)?;
    }
    for _ in 0..ancount {
        idx = skip_dns_name(pkt, idx)?;
        if idx + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[idx + 8], pkt[idx + 9]]));
        idx += 10;
        if idx + rdlen > pkt.len() {
            return None;
        }
        if rtype == 16 && rdlen > 1 {
            let mut pos = idx;
            let end = idx + rdlen;
            let mut out = String::new();
            while pos < end {
                let txt_len = usize::from(pkt[pos]);
                pos += 1;
                if pos + txt_len > end {
                    break;
                }
                out.push_str(&String::from_utf8_lossy(&pkt[pos..pos + txt_len]));
                pos += txt_len;
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
        idx += rdlen;
    }
    None
}

fn parse_first_ptr_answer(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    let mut idx = 12;
    for _ in 0..qdcount {
        idx = skip_dns_name(pkt, idx)?;
        idx = idx.checked_add(4)?;
    }
    for _ in 0..ancount {
        idx = skip_dns_name(pkt, idx)?;
        if idx + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[idx + 8], pkt[idx + 9]]));
        idx += 10;
        if idx + rdlen > pkt.len() {
            return None;
        }
        if rtype == 12 {
            return read_dns_name(pkt, idx);
        }
        idx += rdlen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn private_and_reserved_ips_classify_offline() {
        let lan = perform_ip_lookup("192.168.1.50", "local-only", 24)
            .await
            .expect("lookup rfc1918");
        assert!(lan.is_private);
        assert_eq!(lan.scope, "Private LAN");
        assert_eq!(lan.source, "local-cidr");

        let cgnat = perform_ip_lookup("100.64.12.9", "hybrid", 24)
            .await
            .expect("lookup cgnat");
        assert!(cgnat.is_private);
        assert_eq!(cgnat.scope, "CGNAT");

        let lo = perform_ip_lookup("::1", "hybrid", 24)
            .await
            .expect("lookup loopback v6");
        assert!(lo.is_private);
        assert_eq!(lo.scope, "Loopback");
    }

    #[test]
    fn parses_cymru_txt_and_reverse_arpa() {
        let (asn, cidr, cc) =
            parse_cymru_origin_txt("15169 | 8.8.8.0/24 | US | arin | 2023-12-28").unwrap();
        assert_eq!(asn, "AS15169");
        assert_eq!(cidr, "8.8.8.0/24");
        assert_eq!(cc, "US");
        assert_eq!(
            reverse_dns_name("8.8.4.4".parse().unwrap(), "in-addr.arpa"),
            "4.4.8.8.in-addr.arpa"
        );
    }
}
