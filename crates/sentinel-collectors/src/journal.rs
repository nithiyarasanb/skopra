use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{debug, warn};

use sentinel_core::config::set_private_file_perms;
use sentinel_core::validation::{validate_export_path, validate_search_query, validate_systemd_unit};
use sentinel_core::{JournalEntry, JournalRetentionInfo, SentinelError, SentinelResult};

static PASSWD_USERS: OnceLock<HashMap<u32, String>> = OnceLock::new();

fn resolve_uid_username(uid: u32) -> Option<String> {
    let map = PASSWD_USERS.get_or_init(|| {
        let mut users = HashMap::new();
        if let Ok(content) = fs::read_to_string("/etc/passwd") {
            for line in content.lines() {
                let mut parts = line.split(':');
                if let (Some(name), Some(_), Some(uid_str)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if let Ok(parsed_uid) = uid_str.parse::<u32>() {
                        users.insert(parsed_uid, name.to_string());
                    }
                }
            }
        }
        users
    });
    map.get(&uid).cloned()
}

/// Collects and queries `systemd-journald` entries (system & user-session) using cursors.
pub struct JournalCollector {
    last_cursor: Option<String>,
    last_user_cursor: Option<String>,
    user_only_fallback: bool,
    permission_error: Option<String>,
}

impl JournalCollector {
    pub fn new() -> Self {
        Self {
            last_cursor: None,
            last_user_cursor: None,
            user_only_fallback: false,
            permission_error: None,
        }
    }

    pub fn last_permission_error(&self) -> Option<&str> {
        self.permission_error.as_deref()
    }

    /// Streams newly written journal entries since the last seen cursor (with `--user` fallback when restricted).
    pub async fn poll_new_entries(&mut self, max_lines: usize) -> Vec<JournalEntry> {
        self.permission_error = None;
        let max_s = max_lines.clamp(10, 500).to_string();
        let mut use_user = self.user_only_fallback;

        let build_args = |user_mode: bool, cursor: &Option<String>| -> Vec<String> {
            let mut args = Vec::new();
            if user_mode {
                args.push("--user".to_string());
            }
            args.extend(["-o".into(), "json".into(), "--no-pager".into()]);
            if let Some(ref cur) = cursor {
                args.push(format!("--after-cursor={cur}"));
            }
            args.extend(["-n".into(), max_s.clone()]);
            args
        };

        let mut args = build_args(
            use_user,
            if use_user { &self.last_user_cursor } else { &self.last_cursor },
        );
        let mut out = match timeout(
            Duration::from_secs(3),
            Command::new("journalctl").args(&args).output(),
        )
        .await
        {
            Ok(Ok(o)) => o,
            Ok(Err(err)) => {
                warn!(%err, "failed executing journalctl");
                return Vec::new();
            }
            Err(_) => {
                warn!("journalctl poll timed out");
                return Vec::new();
            }
        };

        if !use_user && !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("No journal files were found") || stderr.contains("Permission") || stderr.contains("Insufficient") {
                self.permission_error = Some(
                    "Showing user-session logs (`journalctl --user`). Add user to 'systemd-journal' or 'adm' for system logs.".to_string(),
                );
                self.user_only_fallback = true;
                use_user = true;
                args = build_args(true, &self.last_user_cursor);
                if let Ok(Ok(user_out)) =
                    timeout(Duration::from_secs(3), Command::new("journalctl").args(&args).output()).await
                {
                    out = user_out;
                } else {
                    return Vec::new();
                }
            } else {
                return Vec::new();
            }
        } else if !out.status.success() {
            return Vec::new();
        }

        let text = String::from_utf8_lossy(&out.stdout);
        let mut entries = Vec::new();
        let forced_scope = if use_user { Some("user") } else { None };
        for line in text.lines() {
            if let Some(entry) = parse_journal_json_line_with_scope(line, forced_scope) {
                if use_user {
                    self.last_user_cursor = Some(entry.cursor.clone());
                } else {
                    self.last_cursor = Some(entry.cursor.clone());
                }
                entries.push(entry);
            }
        }
        debug!(count = entries.len(), user_mode = use_user, "polled journalctl entries");
        entries
    }

    /// Queries filtered journal entries directly from systemd-journald (`all`, `user`, or `system` scopes + optional UID).
    #[allow(clippy::too_many_arguments)]
    pub async fn query_entries(
        min_priority: Option<u8>,
        unit: Option<&str>,
        category: Option<&str>,
        search: Option<&str>,
        since_minutes: Option<u32>,
        limit: usize,
        scope: Option<&str>,
        uid_filter: Option<u32>,
    ) -> SentinelResult<Vec<JournalEntry>> {
        let scope_norm = scope
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "all".to_string());

        let build_query_args = |force_user: bool, force_system: bool| -> SentinelResult<Vec<String>> {
            let mut args: Vec<String> = Vec::new();
            if force_user {
                args.push("--user".into());
            } else if force_system {
                args.push("--system".into());
            }
            args.extend([
                "-o".into(),
                "json".into(),
                "--no-pager".into(),
                "--reverse".into(),
                "-n".into(),
                limit.clamp(1, 1000).to_string(),
            ]);

            if let Some(prio) = min_priority {
                args.push("-p".into());
                args.push(prio.min(7).to_string());
            }
            if let Some(u) = unit {
                if !u.trim().is_empty() {
                    let valid = validate_systemd_unit(u)?;
                    args.push("-u".into());
                    args.push(valid);
                }
            }
            if let Some(mins) = since_minutes {
                let mins_clamped = mins.clamp(1, 10_080);
                args.push("--since".into());
                args.push(format!("{mins_clamped} minutes ago"));
            }
            if let Some(uid) = uid_filter {
                args.push(format!("_UID={uid}"));
            }
            Ok(args)
        };

        let force_user = scope_norm == "user";
        let force_system = scope_norm == "system";
        let args = build_query_args(force_user, force_system)?;

        let search_filter = match search {
            Some(s) if !s.trim().is_empty() => Some(validate_search_query(s)?.to_ascii_lowercase()),
            _ => None,
        };

        let mut used_user_fallback = force_user;
        let mut out = timeout(
            Duration::from_secs(5),
            Command::new("journalctl").args(&args).output(),
        )
        .await
        .map_err(|_| SentinelError::Collector {
            collector: "journal".into(),
            message: "journalctl query timed out".into(),
        })?
        .map_err(SentinelError::Io)?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if (err.contains("Permission") || err.contains("Insufficient") || err.contains("No journal files"))
                && scope_norm == "all"
            {
                let fallback_args = build_query_args(true, false)?;
                used_user_fallback = true;
                out = timeout(
                    Duration::from_secs(5),
                    Command::new("journalctl").args(&fallback_args).output(),
                )
                .await
                .map_err(|_| SentinelError::Collector {
                    collector: "journal".into(),
                    message: "journalctl --user query timed out".into(),
                })?
                .map_err(SentinelError::Io)?;
            } else if err.contains("Permission") || err.contains("Insufficient") {
                return Err(SentinelError::PermissionDenied {
                    message: err.trim().to_string(),
                    hint: "Switch Scope to 'User (--user)' or add your user to 'systemd-journal' / 'adm' group.".into(),
                });
            }
        }

        let cat_filter = category.map(|c| c.trim().to_ascii_lowercase());
        let forced_scope = if used_user_fallback { Some("user") } else if force_system { Some("system") } else { None };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut out_entries = Vec::new();
        for line in text.lines() {
            if let Some(entry) = parse_journal_json_line_with_scope(line, forced_scope) {
                if let Some(ref cf) = cat_filter {
                    if cf != "all" && entry.category.to_ascii_lowercase() != *cf {
                        continue;
                    }
                }
                if let Some(ref q) = search_filter {
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        entry.message,
                        entry.unit.as_deref().unwrap_or(""),
                        entry.syslog_identifier.as_deref().unwrap_or(""),
                        entry.username.as_deref().unwrap_or(""),
                        entry.uid.map(|u| u.to_string()).unwrap_or_default(),
                        entry.category
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q) {
                        continue;
                    }
                }
                out_entries.push(entry);
            }
        }
        Ok(out_entries)
    }

    /// Exports filtered journal entries to JSON or CSV at a validated user path.
    pub fn export_entries(
        entries: &[JournalEntry],
        format: &str,
        dest_path: &Path,
    ) -> SentinelResult<PathBuf> {
        let validated = validate_export_path(dest_path)?;
        if let Some(parent) = validated.parent() {
            fs::create_dir_all(parent)?;
        }

        match format.to_ascii_lowercase().as_str() {
            "json" => {
                let json = serde_json::to_string_pretty(entries)
                    .map_err(|e| SentinelError::Collector {
                        collector: "journal".into(),
                        message: e.to_string(),
                    })?;
                fs::write(&validated, json)?;
            }
            "csv" => {
                let mut csv = String::from(
                    "timestamp,scope,uid,username,severity,category,unit,syslog_identifier,pid,message\n",
                );
                for e in entries {
                    csv.push_str(&format!(
                        "{},{},{},{},{},{},{},{},{},{}\n",
                        csv_escape(&e.timestamp.to_rfc3339()),
                        csv_escape(e.scope.as_deref().unwrap_or("system")),
                        e.uid.map(|u| u.to_string()).unwrap_or_default(),
                        csv_escape(e.username.as_deref().unwrap_or("")),
                        csv_escape(&e.severity),
                        csv_escape(&e.category),
                        csv_escape(e.unit.as_deref().unwrap_or("")),
                        csv_escape(e.syslog_identifier.as_deref().unwrap_or("")),
                        e.pid.map(|p| p.to_string()).unwrap_or_default(),
                        csv_escape(&e.message),
                    ));
                }
                fs::write(&validated, csv)?;
            }
            other => {
                return Err(SentinelError::Validation(format!(
                    "unsupported export format '{other}', expected 'json' or 'csv'"
                )));
            }
        }

        set_private_file_perms(&validated);
        Ok(validated)
    }

    /// Inspects current `systemd-journald` disk usage and retention config without mutating system files.
    pub async fn inspect_journal_retention() -> JournalRetentionInfo {
        let disk_usage = match timeout(
            Duration::from_secs(2),
            Command::new("journalctl").arg("--disk-usage").output(),
        )
        .await
        {
            Ok(Ok(out)) if out.status.success() => {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            _ => "Unavailable".to_string(),
        };

        let mut max_use = None;
        let mut max_file_sec = None;
        let mut config_path = "/etc/systemd/journald.conf".to_string();
        let mut candidates = vec![PathBuf::from("/etc/systemd/journald.conf")];
        if let Ok(dir) = fs::read_dir("/etc/systemd/journald.conf.d") {
            let mut dropins: Vec<PathBuf> = dir
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
                .collect();
            dropins.sort();
            candidates.extend(dropins);
        }

        for path in candidates {
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with('#') || trimmed.is_empty() {
                        continue;
                    }
                    if let Some(val) = trimmed.strip_prefix("SystemMaxUse=") {
                        max_use = Some(val.trim().to_string());
                        config_path = path.display().to_string();
                    } else if let Some(val) = trimmed.strip_prefix("MaxRetentionSec=") {
                        max_file_sec = Some(val.trim().to_string());
                        config_path = path.display().to_string();
                    }
                }
            }
        }

        JournalRetentionInfo {
            disk_usage,
            configured_max_use: max_use,
            configured_max_file_sec: max_file_sec,
            config_path,
            permission_error: None,
        }
    }
}

impl Default for JournalCollector {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_journal_json_line(line: &str) -> Option<JournalEntry> {
    parse_journal_json_line_with_scope(line, None)
}

pub fn parse_journal_json_line_with_scope(
    line: &str,
    forced_scope: Option<&str>,
) -> Option<JournalEntry> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    let cursor = val.get("__CURSOR")?.as_str()?.to_string();

    let ts_usec = val
        .get("__REALTIME_TIMESTAMP")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let timestamp = DateTime::from_timestamp(ts_usec / 1_000_000, ((ts_usec % 1_000_000) * 1000) as u32)
        .unwrap_or_else(Utc::now);

    let priority = val
        .get("PRIORITY")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(6);

    let severity = match priority {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        _ => "debug",
    }
    .to_string();

    let unit = val
        .get("_SYSTEMD_UNIT")
        .or_else(|| val.get("_SYSTEMD_USER_UNIT"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let syslog_identifier = val
        .get("SYSLOG_IDENTIFIER")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let pid = val
        .get("_PID")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u32>().ok());
    let uid = val
        .get("_UID")
        .or_else(|| val.get("_SYSTEMD_OWNER_UID"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u32>().ok());
    let username = uid.and_then(|u| resolve_uid_username(u).or_else(|| if u == 0 { Some("root".into()) } else { None }));
    let scope = Some(
        if forced_scope == Some("user")
            || val.get("_SYSTEMD_USER_UNIT").is_some()
            || val.get("_SYSTEMD_USER_SLICE").is_some()
            || (forced_scope.is_none() && uid.unwrap_or(0) >= 1000)
        {
            "user".to_string()
        } else {
            "system".to_string()
        },
    );
    let hostname = val
        .get("_HOSTNAME")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let transport = val
        .get("_TRANSPORT")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let message = match val.get("MESSAGE") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => {
            let bytes: Vec<u8> = arr
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n as u8))
                .collect();
            String::from_utf8_lossy(&bytes).to_string()
        }
        _ => return None,
    };

    let category = classify_journal_category(
        transport,
        unit.as_deref(),
        syslog_identifier.as_deref(),
        &message,
    );

    Some(JournalEntry {
        cursor,
        timestamp,
        unit,
        syslog_identifier,
        pid,
        uid,
        username,
        scope,
        priority,
        severity,
        category,
        hostname,
        message,
    })
}

pub fn classify_journal_category(
    transport: &str,
    unit: Option<&str>,
    ident: Option<&str>,
    msg: &str,
) -> String {
    let u = unit.unwrap_or("").to_ascii_lowercase();
    let id = ident.unwrap_or("").to_ascii_lowercase();
    let m = msg.to_ascii_lowercase();

    if m.contains("[ufw") || m.contains("nftables") || id.contains("ufw") {
        "Firewall".to_string()
    } else if u.contains("openvpn") || id.contains("openvpn") || u.contains("wireguard") || m.contains("vpn") {
        "Vpn".to_string()
    } else if u.contains("systemd-resolved") || id.contains("systemd-resolved") || u.contains("dnsmasq") {
        "Dns".to_string()
    } else if u.contains("networkmanager") || id.contains("networkmanager") || id.contains("wpa_supplicant") {
        "NetworkManager".to_string()
    } else if id.contains("sudo") || id.contains("sshd") || id.contains("pam") || u.contains("ssh") || m.contains("pam_unix") || m.contains("authentication") {
        "Auth".to_string()
    } else if transport == "kernel" || id == "kernel" {
        "Kernel".to_string()
    } else if !u.is_empty() {
        "Application".to_string()
    } else {
        "System".to_string()
    }
}

fn csv_escape(s: &str) -> String {
    let escaped = s.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_journal_json_and_classifies_categories() {
        let json_line = r#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1796241901977908","PRIORITY":"3","_SYSTEMD_UNIT":"NetworkManager.service","SYSLOG_IDENTIFIER":"NetworkManager","_PID":"1198","MESSAGE":"device (wlo1): supplicant interface state: disconnected"}"#;
        let entry = parse_journal_json_line(json_line).expect("parse journal entry");
        assert_eq!(entry.priority, 3);
        assert_eq!(entry.severity, "err");
        assert_eq!(entry.category, "NetworkManager");
        assert_eq!(entry.pid, Some(1198));
        assert_eq!(entry.scope.as_deref(), Some("system"));

        let user_line = r#"{"__CURSOR":"s=usr;i=2","__REALTIME_TIMESTAMP":"1796293434469940","PRIORITY":"6","_UID":"1000","_SYSTEMD_USER_UNIT":"app-gnome-vpn.scope","SYSLOG_IDENTIFIER":"openvpn3","MESSAGE":"user session started"}"#;
        let uentry = parse_journal_json_line(user_line).expect("parse user journal entry");
        assert_eq!(uentry.uid, Some(1000));
        assert_eq!(uentry.unit.as_deref(), Some("app-gnome-vpn.scope"));
        assert_eq!(uentry.scope.as_deref(), Some("user"));
    }

    #[test]
    fn exports_journal_csv_safely() {
        let entry = JournalEntry {
            cursor: "c1".into(),
            timestamp: Utc::now(),
            unit: Some("test.service".into()),
            syslog_identifier: Some("test".into()),
            pid: Some(42),
            uid: Some(1000),
            username: Some("pepper".into()),
            scope: Some("user".into()),
            priority: 4,
            severity: "warning".into(),
            category: "Application".into(),
            hostname: Some("ubuntu".into()),
            message: "hello, \"world\"".into(),
        };
        let path = std::env::temp_dir().join(format!("sentinel_journal_test_{}.csv", std::process::id()));
        let saved = JournalCollector::export_entries(&[entry], "csv", &path).unwrap();
        let body = fs::read_to_string(&saved).unwrap();
        assert!(body.contains("\"hello, \"\"world\"\"\""));
        let _ = fs::remove_file(&saved);
    }
}
