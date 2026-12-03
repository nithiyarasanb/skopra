use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Datelike, Duration, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::Value;
use tracing::{debug, warn};

use skopra_core::{FirewallAction, FirewallEvent, FirewallStatus};

use super::ip_lookup::classify_ip_scope;

/// Tails `/var/log/ufw.log` AND kernel `journalctl -k` netfilter events (full k=v parsing + raw log).
pub struct FirewallCollector {
    log_path: PathBuf,
    last_offset: u64,
    last_inode: Option<u64>,
    last_journal_cursor: Option<String>,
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
            last_journal_cursor: None,
            last_permission_error: None,
            burst_window: HashMap::new(),
            line_regex: Regex::new(r"\[(UFW\s+[A-Z]+|NFT[^\]]*|IPTABLES[^\]]*|KERNEL[^\]]*)\]")
                .expect("valid regex"),
            repeat_regex: Regex::new(r"message repeated (\d+) times:\s*\[\s*(.+?)\s*\]$")
                .expect("valid regex"),
        }
    }

    /// Reads newly appended lines from `/var/log/ufw.log` (and optionally `journalctl -k` kernel netfilter).
    pub fn poll_new_events_with_journal(
        &mut self,
        burst_threshold: u64,
        burst_window_secs: u64,
        capture_journal_kernel: bool,
    ) -> Vec<FirewallEvent> {
        let mut events = self.poll_file_events(burst_threshold, burst_window_secs);
        if capture_journal_kernel {
            let j_events = self.poll_journal_kernel_events();
            if !j_events.is_empty() {
                // Avoid duplicate rows if rsyslog already wrote exact event into /var/log/ufw.log.
                for jev in j_events {
                    let duplicate = events.iter().any(|fev| {
                        fev.source_ip == jev.source_ip
                            && fev.dest_ip == jev.dest_ip
                            && fev.dest_port == jev.dest_port
                            && fev.action == jev.action
                            && (fev.timestamp - jev.timestamp).num_seconds().abs() <= 1
                    });
                    if !duplicate {
                        self.record_burst(&jev, burst_window_secs);
                        events.push(jev);
                    }
                }
            }
        }
        self.prune_burst_window(burst_window_secs);
        events
    }

    /// Backwards-compatible file-only polling helper.
    pub fn poll_new_events(
        &mut self,
        burst_threshold: u64,
        burst_window_secs: u64,
    ) -> Vec<FirewallEvent> {
        let events = self.poll_file_events(burst_threshold, burst_window_secs);
        self.prune_burst_window(burst_window_secs);
        events
    }

    fn poll_file_events(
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
                        "Permission denied reading {}. Add your user to the 'adm' group (sudo usermod -aG adm $USER) without running Skopra as root.",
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

        if self.last_inode != inode || file_len < self.last_offset {
            self.last_inode = inode;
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
                    warn!(%err, path = %self.log_path.display(), "failed opening firewall log");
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

        debug!(
            count = events.len(),
            burst_ips = self.active_burst_ips(burst_threshold).len(),
            "polled firewall file events"
        );
        events
    }

    /// Reads kernel netfilter/UFW/nftables log events directly from `journalctl -k -o json`.
    fn poll_journal_kernel_events(&mut self) -> Vec<FirewallEvent> {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-k", "-o", "json", "--no-pager"]);
        if let Some(ref cur) = self.last_journal_cursor {
            cmd.args(["--after-cursor", cur, "-n", "120"]);
        } else {
            cmd.args(["-n", "60"]);
        }
        let Ok(out) = cmd.output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut out_events = Vec::new();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(cur) = v.get("__CURSOR").and_then(Value::as_str) {
                self.last_journal_cursor = Some(cur.to_string());
            }
            let Some(msg) = v.get("MESSAGE").and_then(Value::as_str) else {
                continue;
            };
            if !(msg.contains("SRC=") && msg.contains("DST="))
                && !msg.contains("[UFW")
                && !msg.contains("[NFT")
            {
                continue;
            }
            let host = v.get("_HOSTNAME").and_then(Value::as_str);
            let ts = v
                .get("__REALTIME_TIMESTAMP")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|us| DateTime::from_timestamp_micros(us))
                .unwrap_or_else(Utc::now);

            let synthetic = if let Some(h) = host {
                format!("{} {} kernel: {}", ts.to_rfc3339(), h, msg)
            } else {
                format!("{} localhost kernel: {}", ts.to_rfc3339(), msg)
            };
            if let Some(mut ev) = self.parse_log_line(&synthetic) {
                ev.timestamp = ts;
                if let Some(h) = host {
                    ev.hostname = Some(h.to_string());
                }
                if ev.source_kind == "UfwLog" || ev.source_kind == "Kernel" {
                    ev.source_kind = "KernelJournal".to_string();
                }
                out_events.push(ev);
            }
        }
        out_events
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
                    trimmed
                        .strip_prefix("ENABLED=")
                        .map(|val| val.trim().eq_ignore_ascii_case("yes"))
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

    /// Parses a single UFW / netfilter / nftables / rsyslog-repeated log line into a full `FirewallEvent`.
    pub fn parse_log_line(&self, raw_line: &str) -> Option<FirewallEvent> {
        let line = raw_line.trim();
        if line.is_empty() {
            return None;
        }

        let mut repeat_count: u32 = 1;
        let effective_body: String = if let Some(caps) = self.repeat_regex.captures(line) {
            repeat_count = caps.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(1);
            caps.get(2)
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| line.to_string())
        } else {
            line.to_string()
        };

        if !effective_body.contains("SRC=") && !effective_body.contains("[UFW") && !effective_body.contains("[NFT") {
            return None;
        }

        let timestamp = parse_syslog_timestamp(line).unwrap_or_else(Utc::now);
        let hostname = parse_syslog_hostname(line);

        let rule_prefix = self
            .line_regex
            .captures(&effective_body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "NETFILTER".to_string());

        let action = if rule_prefix.contains("BLOCK")
            || rule_prefix.contains("DROP")
            || rule_prefix.contains("REJECT")
        {
            FirewallAction::Block
        } else if rule_prefix.contains("ALLOW") || rule_prefix.contains("ACCEPT") {
            FirewallAction::Allow
        } else if rule_prefix.contains("AUDIT") {
            FirewallAction::Audit
        } else {
            FirewallAction::Unknown
        };

        let (fields, flags) = parse_all_fields_and_flags(&effective_body);
        let source_ip = fields
            .get("SRC")
            .cloned()
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let dest_ip = fields
            .get("DST")
            .cloned()
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let source_port = fields.get("SPT").and_then(|v| v.parse::<u16>().ok());
        let dest_port = fields.get("DPT").and_then(|v| v.parse::<u16>().ok());
        let proto_raw = fields
            .get("PROTO")
            .cloned()
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let protocol = normalize_protocol(&proto_raw);
        let interface_in = fields.get("IN").filter(|s| !s.is_empty()).cloned();
        let interface_out = fields.get("OUT").filter(|s| !s.is_empty()).cloned();
        let mac = fields.get("MAC").filter(|s| !s.is_empty()).cloned();
        let packet_len = fields.get("LEN").and_then(|v| v.parse::<u32>().ok());
        let ttl = fields.get("TTL").and_then(|v| v.parse::<u16>().ok());
        let tos = fields.get("TOS").filter(|s| !s.is_empty()).cloned();
        let ip_id = fields.get("ID").filter(|s| !s.is_empty()).cloned();
        let window_size = fields.get("WINDOW").and_then(|v| v.parse::<u32>().ok());
        let fw_mark = fields.get("MARK").filter(|s| !s.is_empty()).cloned();
        let tcp_flags = if flags.is_empty() {
            None
        } else {
            Some(flags.join(","))
        };

        let src_is_private = source_ip
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| classify_ip_scope(ip).0);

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
            interface_in
                .as_deref()
                .or(interface_out.as_deref())
                .unwrap_or("unknown")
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
            raw_line: line.to_string(),
            hostname,
            packet_len,
            ttl,
            tos,
            ip_id,
            tcp_flags,
            window_size,
            fw_mark,
            fields,
            src_is_private,
            src_country_code: None,
            src_country: None,
            src_asn: None,
            src_org: None,
            src_rdns: None,
            dst_country_code: None,
            dst_asn: None,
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

fn parse_all_fields_and_flags(body: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut fields = BTreeMap::new();
    let mut flags = Vec::new();
    for tok in body.split_whitespace() {
        let clean = tok.trim_matches(|c| c == '[' || c == ']');
        if let Some((k, v)) = clean.split_once('=') {
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                // Keep first LEN= (outer IP length) if repeated in UDP/TCP inner header
                fields.entry(k.to_string()).or_insert_with(|| v.to_string());
            }
        } else if matches!(
            clean,
            "DF" | "MF" | "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG" | "CWR" | "ECE"
        ) {
            let f = clean.to_string();
            if !flags.contains(&f) {
                flags.push(f);
            }
        }
    }
    (fields, flags)
}

fn parse_syslog_hostname(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().is_some_and(|t| DateTime::parse_from_rfc3339(t).is_ok()) {
        return tokens.get(1).map(|s| s.trim_end_matches(':').to_string());
    }
    // Traditional format: Dec  1 12:10:05 ubuntu-host kernel: ...
    if tokens.len() >= 5 && tokens[2].contains(':') {
        return Some(tokens[3].trim_end_matches(':').to_string());
    }
    None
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
    // Traditional Linux syslog format: "Dec  3 01:32:18"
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
        assert_eq!(ev1.hostname.as_deref(), Some("pepper"));
        assert_eq!(ev1.packet_len, Some(29));
        assert_eq!(ev1.ttl, Some(64));
        assert_eq!(ev1.tcp_flags.as_deref(), Some("DF"));
        assert_eq!(ev1.src_is_private, Some(true));
        assert_eq!(ev1.fields.get("ID").map(String::as_str), Some("2364"));
        assert!(ev1.raw_line.contains("[UFW BLOCK]"));

        let repeated = "2026-12-01T00:36:23.619751+05:30 pepper kernel: message repeated 4 times: [ [UFW BLOCK] IN=wlo1 OUT= SRC=8.8.8.8 DST=10.0.0.2 PROTO=TCP SYN WINDOW=64240 DPT=22 ]";
        let ev2 = collector.parse_log_line(repeated).expect("parse repeat line");
        assert_eq!(ev2.repeat_count, 4);
        assert_eq!(ev2.protocol, "TCP");
        assert_eq!(ev2.tcp_flags.as_deref(), Some("SYN"));
        assert_eq!(ev2.window_size, Some(64240));
        assert_eq!(ev2.src_is_private, Some(false));

        let trad = "Dec  1 12:10:05 linux-host kernel: [1234.567] [UFW ALLOW] IN=eth0 OUT= SRC=172.16.0.9 DST=172.16.0.1 PROTO=TCP SPT=55123 DPT=443";
        let ev3 = collector.parse_log_line(trad).expect("parse traditional syslog line");
        assert_eq!(ev3.action, FirewallAction::Allow);
        assert_eq!(ev3.dest_port, Some(443));
        assert_eq!(ev3.hostname.as_deref(), Some("linux-host"));
    }
}
