use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, Duration, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use tracing::{debug, warn};

use sentinel_core::{FirewallAction, FirewallEvent, FirewallStatus};

/// Tails `/var/log/ufw.log` (handling logrotate & rsyslog repeat lines) and reads kernel/nftables events.
pub struct FirewallCollector {
    log_path: PathBuf,
    last_offset: u64,
    last_inode: Option<u64>,
    last_permission_error: Option<String>,
    burst_window: HashMap<String, VecDeque<DateTime<Utc>>>,
    line_regex: Regex,
    repeat_regex: Regex,
}

impl FirewallCollector {
    pub fn new(log_path: impl Into<PathBuf>) -> Self {
        Self {
            log_path: log_path.into(),
            last_offset: 0,
            last_inode: None,
            last_permission_error: None,
            burst_window: HashMap::new(),
            line_regex: Regex::new(r"\[(UFW\s+[A-Z]+|NFT[^\]]*|KERNEL[^\]]*)\]").expect("valid regex"),
            repeat_regex: Regex::new(r"message repeated (\d+) times:\s*\[\s*(.+?)\s*\]$")
                .expect("valid regex"),
        }
    }

    /// Reads newly appended lines from `/var/log/ufw.log` (or tails the last 256 KiB on first start).
    pub fn poll_new_events(
        &mut self,
        burst_threshold: u64,
        burst_window_secs: u64,
    ) -> Vec<FirewallEvent> {
        self.last_permission_error = None;
        if !self.log_path.exists() {
            return Vec::new();
        }

        let meta = match fs::metadata(&self.log_path) {
            Ok(m) => m,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    self.last_permission_error = Some(format!(
                        "Permission denied reading {}. Add your user to the 'adm' group (sudo usermod -aG adm $USER) without running Ubuntu Sentinel as root.",
                        self.log_path.display()
                    ));
                }
                return Vec::new();
            }
        };

        let file_len = meta.len();
        #[cfg(unix)]
        let inode = Some(meta.ino());
        #[cfg(not(unix))]
        let inode = None;

        // Detect log rotation or truncation.
        if self.last_inode != inode || file_len < self.last_offset {
            self.last_inode = inode;
            // On initial read or rotation, read up to last 256 KiB so 7-day DB gets recent history without scanning gigabytes.
            self.last_offset = file_len.saturating_sub(256 * 1024);
        }

        let mut file = match File::open(&self.log_path) {
            Ok(f) => f,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    self.last_permission_error = Some(format!(
                        "Cannot read {}: permission denied. Ensure user belongs to 'adm' group.",
                        self.log_path.display()
                    ));
                } else {
                    warn!(%err, path = %self.log_path.display(), "failed opening UFW log");
                }
                return Vec::new();
            }
        };

        if file.seek(SeekFrom::Start(self.last_offset)).is_err() {
            return Vec::new();
        }

        let mut reader = BufReader::new(file);
        let mut events = Vec::new();
        let mut buf = String::new();
        while let Ok(bytes) = reader.read_line(&mut buf) {
            if bytes == 0 {
                break;
            }
            self.last_offset += bytes as u64;
            if let Some(ev) = self.parse_log_line(&buf) {
                self.record_burst(&ev, burst_window_secs);
                events.push(ev);
            }
            buf.clear();
        }

        self.prune_burst_window(burst_window_secs);
        debug!(count = events.len(), burst_ips = self.active_burst_ips(burst_threshold).len(), "polled firewall events");
        events
    }

    pub fn active_burst_ips(&self, burst_threshold: u64) -> Vec<String> {
        self.burst_window
            .iter()
            .filter_map(|(ip, q)| {
                if q.len() as u64 >= burst_threshold {
                    Some(ip.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Reads static firewall configuration & permission status without mutating anything.
    pub fn collect_status(
        &self,
        events_24h: u64,
        blocked_24h: u64,
        allowed_24h: u64,
        burst_threshold: u64,
        read_only_mode: bool,
    ) -> FirewallStatus {
        let ufw_installed = Path::new("/usr/sbin/ufw").exists() || Path::new("/sbin/ufw").exists();
        let nft_installed = Path::new("/usr/sbin/nft").exists() || Path::new("/sbin/nft").exists();
        let ufw_active = fs::read_to_string("/etc/ufw/ufw.conf")
            .ok()
            .and_then(|c| {
                c.lines().find_map(|l| {
                    let trimmed = l.trim();
                    if let Some(val) = trimmed.strip_prefix("ENABLED=") {
                        Some(val.trim().eq_ignore_ascii_case("yes"))
                    } else {
                        None
                    }
                })
            });

        let log_readable = fs::File::open(&self.log_path).is_ok();

        FirewallStatus {
            ufw_installed,
            nft_installed,
            ufw_active,
            log_path: self.log_path.display().to_string(),
            log_readable,
            permission_error: self.last_permission_error.clone(),
            read_only_mode,
            events_24h,
            blocked_24h,
            allowed_24h,
            active_burst_ips: self.active_burst_ips(burst_threshold),
        }
    }

    /// Parses a single UFW / netfilter / rsyslog-repeated log line into a structured `FirewallEvent`.
    pub fn parse_log_line(&self, raw_line: &str) -> Option<FirewallEvent> {
        let line = raw_line.trim();
        if line.is_empty() {
            return None;
        }

        let mut repeat_count: u32 = 1;
        let effective_body: String = if let Some(caps) = self.repeat_regex.captures(line) {
            repeat_count = caps.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(1);
            caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_else(|| line.to_string())
        } else {
            line.to_string()
        };

        if !effective_body.contains("SRC=") && !effective_body.contains("[UFW") {
            return None;
        }

        let timestamp = parse_syslog_timestamp(line).unwrap_or_else(Utc::now);

        let rule_prefix = self
            .line_regex
            .captures(&effective_body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "NETFILTER".to_string());

        let action = if rule_prefix.contains("BLOCK") || rule_prefix.contains("DROP") || rule_prefix.contains("REJECT") {
            FirewallAction::Block
        } else if rule_prefix.contains("ALLOW") || rule_prefix.contains("ACCEPT") {
            FirewallAction::Allow
        } else if rule_prefix.contains("AUDIT") {
            FirewallAction::Audit
        } else {
            FirewallAction::Unknown
        };

        let source_ip = extract_kv(&effective_body, "SRC=").unwrap_or_else(|| "0.0.0.0".to_string());
        let dest_ip = extract_kv(&effective_body, "DST=").unwrap_or_else(|| "0.0.0.0".to_string());
        let source_port = extract_kv(&effective_body, "SPT=").and_then(|v| v.parse::<u16>().ok());
        let dest_port = extract_kv(&effective_body, "DPT=").and_then(|v| v.parse::<u16>().ok());
        let proto_raw = extract_kv(&effective_body, "PROTO=").unwrap_or_else(|| "UNKNOWN".to_string());
        let protocol = normalize_protocol(&proto_raw);
        let interface_in = extract_kv(&effective_body, "IN=").filter(|s| !s.is_empty());
        let interface_out = extract_kv(&effective_body, "OUT=").filter(|s| !s.is_empty());
        let mac = extract_kv(&effective_body, "MAC=").filter(|s| !s.is_empty());

        let source_kind = if rule_prefix.starts_with("UFW") {
            "UfwLog".to_string()
        } else if rule_prefix.starts_with("NFT") {
            "Nftables".to_string()
        } else {
            "Kernel".to_string()
        };

        let summary = format!(
            "{} {} {}:{} -> {}:{} ({})",
            action.as_str(),
            protocol,
            source_ip,
            source_port.map(|p| p.to_string()).unwrap_or_else(|| "*".into()),
            dest_ip,
            dest_port.map(|p| p.to_string()).unwrap_or_else(|| "*".into()),
            interface_in.as_deref().or(interface_out.as_deref()).unwrap_or("unknown")
        );

        Some(FirewallEvent {
            id: None,
            timestamp,
            action,
            source_ip,
            dest_ip,
            source_port,
            dest_port,
            protocol,
            interface_in,
            interface_out,
            mac,
            rule_prefix,
            source_kind,
            repeat_count,
            raw_summary: summary,
        })
    }

    fn record_burst(&mut self, ev: &FirewallEvent, window_secs: u64) {
        if ev.action != FirewallAction::Block {
            return;
        }
        let q = self.burst_window.entry(ev.source_ip.clone()).or_default();
        for _ in 0..ev.repeat_count.min(200) {
            q.push_back(ev.timestamp);
        }
        let cutoff = Utc::now() - Duration::seconds(window_secs as i64);
        while let Some(front) = q.front() {
            if *front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    fn prune_burst_window(&mut self, window_secs: u64) {
        let cutoff = Utc::now() - Duration::seconds(window_secs as i64);
        self.burst_window.retain(|_, q| {
            while let Some(front) = q.front() {
                if *front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == ']')
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn normalize_protocol(raw: &str) -> String {
    match raw.trim() {
        "1" => "ICMP".to_string(),
        "2" => "IGMP".to_string(),
        "6" => "TCP".to_string(),
        "17" => "UDP".to_string(),
        "47" => "GRE".to_string(),
        "58" => "ICMPv6".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

fn parse_syslog_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let first_tok = line.split_whitespace().next()?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(first_tok) {
        return Some(dt.with_timezone(&Utc));
    }
    // Traditional Ubuntu 22.04 syslog format: "Dec  3 01:32:18"
    if line.len() >= 15 {
        let prefix = &line[..15];
        let year = Local::now().year();
        let with_year = format!("{year} {prefix}");
        if let Ok(naive) = NaiveDateTime::parse_from_str(&with_year, "%Y %b %e %H:%M:%S") {
            if let Some(local_dt) = Local.from_local_datetime(&naive).single() {
                return Some(local_dt.with_timezone(&Utc));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ufw_iso_and_traditional_and_repeat_lines() {
        let collector = FirewallCollector::new("/var/log/ufw.log");

        let iso = "2026-12-01T00:36:18.446640+05:30 pepper kernel: [UFW BLOCK] IN=wlo1 OUT= MAC=80:91:33:4d:c9:d7 SRC=192.168.29.1 DST=192.168.29.250 LEN=29 TOS=0x00 PREC=0x00 TTL=64 ID=2364 DF PROTO=UDP SPT=37665 DPT=7 LEN=9";
        let ev1 = collector.parse_log_line(iso).expect("parse iso line");
        assert_eq!(ev1.action, FirewallAction::Block);
        assert_eq!(ev1.source_ip, "192.168.29.1");
        assert_eq!(ev1.dest_port, Some(7));
        assert_eq!(ev1.protocol, "UDP");
        assert_eq!(ev1.interface_in.as_deref(), Some("wlo1"));

        let repeated = "2026-12-01T00:36:23.619751+05:30 pepper kernel: message repeated 4 times: [ [UFW BLOCK] IN=wlo1 OUT= SRC=10.0.0.5 DST=10.0.0.2 PROTO=2 ]";
        let ev2 = collector.parse_log_line(repeated).expect("parse repeat line");
        assert_eq!(ev2.repeat_count, 4);
        assert_eq!(ev2.protocol, "IGMP");

        let trad = "Dec  1 12:10:05 ubuntu-host kernel: [1234.567] [UFW ALLOW] IN=eth0 OUT= SRC=172.16.0.9 DST=172.16.0.1 PROTO=TCP SPT=55123 DPT=443";
        let ev3 = collector.parse_log_line(trad).expect("parse traditional syslog line");
        assert_eq!(ev3.action, FirewallAction::Allow);
        assert_eq!(ev3.dest_port, Some(443));
    }
}
