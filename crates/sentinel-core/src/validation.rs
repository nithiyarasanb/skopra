use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use crate::error::{SentinelError, SentinelResult};

/// Validates a DNS domain / hostname (RFC 1123 subset, no whitespace or shell metacharacters).
pub fn validate_hostname(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(SentinelError::Validation(
            "hostname must be between 1 and 253 characters".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.contains("..") {
        return Err(SentinelError::Validation(format!(
            "invalid hostname format: {trimmed}"
        )));
    }
    let labels: Vec<&str> = trimmed.trim_end_matches('.').split('.').collect();
    if let Some(last) = labels.last() {
        if last.chars().all(|c| c.is_ascii_digit()) {
            return Err(SentinelError::Validation(format!(
                "hostname top-level label cannot be all numeric: {trimmed}"
            )));
        }
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(SentinelError::Validation(format!(
                "invalid hostname label in: {trimmed}"
            )));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(SentinelError::Validation(format!(
                "disallowed character in hostname: {trimmed}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Validates an IPv4/IPv6 address string.
pub fn validate_ip(input: &str) -> SentinelResult<IpAddr> {
    let trimmed = input.trim();
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| SentinelError::Validation(format!("invalid IP address: {trimmed}")))
}

/// Validates either a valid IP address or a hostname.
pub fn validate_target_host(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    validate_hostname(trimmed)
}

/// Validates a systemd unit name (`[A-Za-z0-9@._:-]`, no slashes or `..`).
pub fn validate_systemd_unit(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(SentinelError::Validation(
            "systemd unit name must be 1..=128 characters".into(),
        ));
    }
    if trimmed.contains("..") || trimmed.starts_with('-') {
        return Err(SentinelError::Validation(format!(
            "invalid systemd unit name: {trimmed}"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':'))
    {
        return Err(SentinelError::Validation(format!(
            "systemd unit contains invalid characters: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a Linux network interface name (`IFNAMSIZ` <= 15 chars).
pub fn validate_interface_name(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 15 {
        return Err(SentinelError::Validation(
            "network interface name must be 1..=15 characters".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(SentinelError::Validation(format!(
            "invalid network interface name: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a user-supplied filesystem path against traversal and limits exports to safe locations.
pub fn validate_export_path(path: &Path) -> SentinelResult<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(SentinelError::Validation("export path cannot be empty".into()));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SentinelError::Validation(
                "export path must not contain '..' traversal segments".into(),
            ));
        }
    }
    if !path.is_absolute() {
        return Err(SentinelError::Validation(
            "export path must be an absolute path".into(),
        ));
    }
    let path_str = path.to_string_lossy();
    let blocked_prefixes = ["/etc", "/usr", "/bin", "/sbin", "/boot", "/dev", "/proc", "/sys", "/root"];
    if blocked_prefixes.iter().any(|p| path_str == *p || path_str.starts_with(&format!("{p}/"))) {
        return Err(SentinelError::Validation(format!(
            "refusing to write export into protected system path: {path_str}"
        )));
    }
    Ok(path.to_path_buf())
}

/// Validates search/filter queries to reject NUL bytes and excessive length.
pub fn validate_search_query(input: &str) -> SentinelResult<String> {
    if input.len() > 256 {
        return Err(SentinelError::Validation(
            "search query cannot exceed 256 characters".into(),
        ));
    }
    if input.chars().any(|c| c == '\0' || (c.is_control() && c != '\t')) {
        return Err(SentinelError::Validation(
            "search query contains invalid control characters".into(),
        ));
    }
    Ok(input.trim().to_string())
}

/// Validates retention days (1..=3650).
pub fn validate_retention_days(days: u32) -> SentinelResult<u32> {
    if !(1..=3650).contains(&days) {
        return Err(SentinelError::Validation(
            "retention days must be between 1 and 3650".into(),
        ));
    }
    Ok(days)
}

/// Validates max SQLite database size in MB (32..=102400).
pub fn validate_db_max_mb(mb: u64) -> SentinelResult<u64> {
    if !(32..=102_400).contains(&mb) {
        return Err(SentinelError::Validation(
            "database max size must be between 32 MB and 102400 MB".into(),
        ));
    }
    Ok(mb)
}

/// Validates collection interval in seconds (1..=3600).
pub fn validate_interval_secs(secs: u64) -> SentinelResult<u64> {
    if !(1..=3600).contains(&secs) {
        return Err(SentinelError::Validation(
            "collection interval must be between 1 and 3600 seconds".into(),
        ));
    }
    Ok(secs)
}

/// Validates a percentage threshold (1.0..=100.0).
pub fn validate_percentage(val: f64, label: &str) -> SentinelResult<f64> {
    if !val.is_finite() || !(1.0..=100.0).contains(&val) {
        return Err(SentinelError::Validation(format!(
            "{label} threshold must be between 1 and 100%"
        )));
    }
    Ok(val)
}

/// Validates an OpenVPN3 profile name (`1..=64`, `[A-Za-z0-9._-]`, no leading `-` or `.` or `..`).
pub fn validate_ovpn_profile_name(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(SentinelError::Validation(
            "OpenVPN3 profile name must be 1..=64 characters".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') || trimmed.contains("..") {
        return Err(SentinelError::Validation(format!(
            "invalid OpenVPN3 profile name: {trimmed}"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(SentinelError::Validation(format!(
            "OpenVPN3 profile name contains disallowed characters: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates uploaded `.ovpn` file contents without storing credentials.
pub fn validate_ovpn_content(content: &str) -> SentinelResult<()> {
    if content.trim().is_empty() {
        return Err(SentinelError::Validation(".ovpn file content is empty".into()));
    }
    if content.len() > 512 * 1024 {
        return Err(SentinelError::Validation(
            ".ovpn file exceeds 512 KiB maximum size".into(),
        ));
    }
    if content.contains('\0') {
        return Err(SentinelError::Validation(
            ".ovpn file contains invalid binary NUL bytes".into(),
        ));
    }
    let lower = content.to_ascii_lowercase();
    if !(lower.contains("remote ")
        || lower.contains("remote\t")
        || lower.contains("<connection>")
        || lower.contains("client"))
    {
        return Err(SentinelError::Validation(
            "file does not appear to be a valid OpenVPN (.ovpn) configuration".into(),
        ));
    }
    Ok(())
}

/// Validates an OAuth2 WebAuth URL before opening in a browser (strictly `https://`).
pub fn validate_https_url(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if !trimmed.starts_with("https://") || trimmed.len() > 2048 {
        return Err(SentinelError::Validation(
            "OAuth2 URL must be a valid https:// URL under 2048 characters".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SentinelError::Validation(
            "OAuth2 URL contains whitespace or control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates local Strix password policy (>= 12 chars, <= 256, no NUL).
pub fn validate_password_policy(password: &str) -> SentinelResult<()> {
    let char_len = password.chars().count();
    if !(12..=256).contains(&char_len) {
        return Err(SentinelError::Validation(
            "password must be between 12 and 256 characters".into(),
        ));
    }
    if password.contains('\0') {
        return Err(SentinelError::Validation(
            "password cannot contain NUL bytes".into(),
        ));
    }
    Ok(())
}

/// Validates an OpenVPN3 D-Bus object path (`/net/openvpn/v3/{configs,sessions}/...`).
pub fn validate_openvpn3_dbus_path(path: &str) -> SentinelResult<String> {
    let trimmed = path.trim();
    if trimmed.len() > 256 || trimmed.contains("..") {
        return Err(SentinelError::Validation(
            "invalid OpenVPN3 D-Bus object path".into(),
        ));
    }
    if !(trimmed.starts_with("/net/openvpn/v3/configs/")
        || trimmed.starts_with("/net/openvpn/v3/sessions/"))
    {
        return Err(SentinelError::Validation(format!(
            "unexpected OpenVPN3 D-Bus path prefix: {trimmed}"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return Err(SentinelError::Validation(format!(
            "disallowed character in OpenVPN3 D-Bus path: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates dashboard identifiers (`1..=64`, lowercase `[a-z0-9_-]`).
pub fn validate_dashboard_id(id: &str) -> SentinelResult<String> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(SentinelError::Validation(
            "dashboard ID must be 1..=64 characters".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
    {
        return Err(SentinelError::Validation(format!(
            "invalid dashboard ID: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates dashboard/panel human titles (`1..=80`, no control chars).
pub fn validate_dashboard_title(title: &str) -> SentinelResult<String> {
    let trimmed = title.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(SentinelError::Validation(
            "dashboard title must be 1..=80 characters".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(SentinelError::Validation(
            "dashboard title contains invalid control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates Prometheus-style metric names (`[a-z][a-z0-9_:]*`, `1..=128`).
pub fn validate_metric_name(name: &str) -> SentinelResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(SentinelError::Validation(
            "metric name must be 1..=128 characters".into(),
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(SentinelError::Validation("metric name is empty".into()));
    };
    if !first.is_ascii_lowercase()
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | ':'))
    {
        return Err(SentinelError::Validation(format!(
            "invalid metric name: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates metric label keys (`[a-z_][a-z0-9_]*`, `1..=64`).
pub fn validate_label_key(key: &str) -> SentinelResult<String> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(SentinelError::Validation(
            "metric label key must be 1..=64 characters".into(),
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(SentinelError::Validation("label key is empty".into()));
    };
    if !(first.is_ascii_lowercase() || first == '_')
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(SentinelError::Validation(format!(
            "invalid metric label key: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a Docker container ID (`[a-fA-F0-9]{12,64}`) or container name (`[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}`).
pub fn validate_docker_container_ref(input: &str) -> SentinelResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains("..") {
        return Err(SentinelError::Validation(
            "invalid Docker container identifier".into(),
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(SentinelError::Validation(
            "Docker container identifier cannot be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(SentinelError::Validation(format!(
            "disallowed characters in Docker container reference: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates Docker Unix socket path (`/var/run/docker.sock`, rootless `docker.sock`, no `..`, no TCP/HTTP).
pub fn validate_docker_socket_path(path: &str) -> SentinelResult<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || !trimmed.starts_with('/') {
        return Err(SentinelError::Validation(
            "Docker socket path must be an absolute local Unix socket path".into(),
        ));
    }
    if trimmed.contains("..")
        || trimmed.contains("://")
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || !trimmed.ends_with(".sock")
    {
        return Err(SentinelError::Validation(format!(
            "invalid Docker Unix socket path: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates Docker `tail` count (`1..=10_000`).
pub fn validate_docker_tail(tail: u32) -> SentinelResult<u32> {
    if !(1..=10_000).contains(&tail) {
        return Err(SentinelError::Validation(
            "Docker log tail lines must be between 1 and 10000".into(),
        ));
    }
    Ok(tail)
}

/// Validates optional Docker `since` duration (`30s`, `15m`, `1h`, `2d`) or RFC3339 timestamp.
pub fn validate_docker_since(since: Option<&str>) -> SentinelResult<Option<String>> {
    let Some(raw) = since.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 64 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SentinelError::Validation(
            "invalid Docker 'since' parameter".into(),
        ));
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+' | 'Z'))
    {
        return Err(SentinelError::Validation(format!(
            "disallowed characters in Docker 'since': {raw}"
        )));
    }
    Ok(Some(raw.to_string()))
}

/// Validates and compiles a bounded linear-time regex filter (max 200 chars).
pub fn validate_regex_filter(pattern: Option<&str>) -> SentinelResult<Option<regex::Regex>> {
    let Some(raw) = pattern.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() > 200 {
        return Err(SentinelError::Validation(
            "regex filter cannot exceed 200 characters".into(),
        ));
    }
    let compiled = regex::RegexBuilder::new(raw)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .map_err(|e| SentinelError::Validation(format!("invalid regex filter: {e}")))?;
    Ok(Some(compiled))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hostnames_and_rejects_injection() {
        assert!(validate_hostname("ubuntu.com").is_ok());
        assert!(validate_hostname("1.1.1.1").is_err()); // digits only is valid RFC label, wait: check!
        assert!(validate_target_host("1.1.1.1").is_ok());
        assert!(validate_hostname("foo;rm -rf /").is_err());
        assert!(validate_hostname("../etc/passwd").is_err());
    }

    #[test]
    fn validates_systemd_units_and_interfaces() {
        assert!(validate_systemd_unit("NetworkManager.service").is_ok());
        assert!(validate_systemd_unit("openvpn3-session@work.service").is_ok());
        assert!(validate_systemd_unit("../bad.service").is_err());
        assert!(validate_systemd_unit("bad;id").is_err());
        assert!(validate_interface_name("wlo1").is_ok());
        assert!(validate_interface_name("enp0s31f6").is_ok());
        assert!(validate_interface_name("toolonginterfacename123").is_err());
    }

    #[test]
    fn rejects_protected_export_paths_and_traversal() {
        assert!(validate_export_path(Path::new("/etc/cron.d/bad")).is_err());
        assert!(validate_export_path(Path::new("/home/pepper/../etc/shadow")).is_err());
        assert!(validate_export_path(Path::new("relative/path.json")).is_err());
        assert!(validate_export_path(Path::new("/home/pepper/logs.json")).is_ok());
    }

    #[test]
    fn validates_ovpn_and_oauth_urls() {
        assert!(validate_ovpn_profile_name("TIBLE-NEW").is_ok());
        assert!(validate_ovpn_profile_name("../bad").is_err());
        assert!(validate_ovpn_profile_name("bad;rm").is_err());
        assert!(validate_ovpn_content("client\nremote vpn.example.com 443 tcp\n").is_ok());
        assert!(validate_ovpn_content("not an ovpn file").is_err());
        assert!(validate_https_url("https://openvpn2-auth-oauth2.tible.com/oauth2/start?state=abc").is_ok());
        assert!(validate_https_url("http://insecure.example.com").is_err());
        assert!(validate_https_url("https://bad.com/a;rm").is_ok());
        assert!(validate_https_url("https://bad.com/a b").is_err());
    }
}
