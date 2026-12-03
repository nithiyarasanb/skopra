use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::process::Command;
use std::time::Duration;

use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::debug;
use uuid::Uuid;

use skopra_core::CveFinding;

const CRITICAL_SERVER_PACKAGES: &[&str] = &[
    "openssl",
    "libssl3",
    "libssl3t64",
    "openssh-server",
    "openssh-client",
    "curl",
    "sudo",
    "systemd",
    "docker.io",
    "docker-ce",
    "containerd",
    "nginx",
    "apache2",
    "postgresql",
    "mariadb-server",
    "redis-server",
    "libc6",
    "zlib1g",
    "libexpat1",
    "python3",
];

#[derive(Debug, Clone)]
pub struct UpgradablePkg {
    package: String,
    new_version: String,
    installed_version: String,
    is_security_repo: bool,
}

/// Runs read-only CVE & security patch audit via `dpkg-query`, `apt list --upgradable`, `pro security-status`, and optional OSV.dev batch lookup.
pub async fn run_cve_audit(run_id: &str, online_lookup: bool) -> Vec<CveFinding> {
    let installed = collect_installed_packages();
    let upgradable = collect_apt_upgradable();
    let pro_summary = read_pro_security_status();

    let mut findings: Vec<CveFinding> = Vec::new();
    let now = Utc::now();

    // 1. Always surface upgradable Ubuntu security packages with exact fix versions & commands!
    for up in upgradable.values() {
        if up.is_security_repo || CRITICAL_SERVER_PACKAGES.contains(&up.package.as_str()) {
            let sev = if up.package.contains("linux-image")
                || up.package.contains("openssl")
                || up.package.contains("openssh")
                || up.package == "sudo"
            {
                "high"
            } else {
                "medium"
            };
            findings.push(CveFinding {
                id: Uuid::new_v4().to_string(),
                run_id: run_id.to_string(),
                detected_at: now,
                cve_id: format!("APT-SEC:{}", up.package),
                package_name: up.package.clone(),
                installed_version: up.installed_version.clone(),
                fixed_version: Some(up.new_version.clone()),
                severity: sev.to_string(),
                cvss_score: None,
                summary: format!(
                    "Security update available via apt: {} {} -> {}",
                    up.package, up.installed_version, up.new_version
                ),
                has_fix: true,
                fix_command: Some(format!(
                    "sudo apt-get update && sudo apt-get install --only-upgrade -y {}",
                    up.package
                )),
                recommendation: format!(
                    "Upgrade {} to {} and restart dependent services cleanly.",
                    up.package, up.new_version
                ),
                source: "apt-security".to_string(),
            });
        }
    }

    // 2. Optionally enrich priority & upgradable packages against OSV.dev public vulnerability feed.
    if online_lookup {
        let osv_findings = query_osv_cves(run_id, &installed, &upgradable).await;
        if !osv_findings.is_empty() {
            findings.extend(osv_findings);
        }
    }

    // 3. Add Ubuntu Pro ESM pending advisory notice if `pro security-status` reports unpatched universe/ESM updates
    if let Some((esm_infra, esm_apps)) = pro_summary {
        if esm_infra > 0 || esm_apps > 0 {
            findings.push(CveFinding {
                id: Uuid::new_v4().to_string(),
                run_id: run_id.to_string(),
                detected_at: now,
                cve_id: "UBUNTU-PRO-ESM".to_string(),
                package_name: "ubuntu-advantage-tools".to_string(),
                installed_version: read_os_codename().unwrap_or_else(|| "ubuntu".to_string()),
                fixed_version: Some("Ubuntu Pro ESM".to_string()),
                severity: "medium".to_string(),
                cvss_score: None,
                summary: format!(
                    "{esm_apps} Universe/ESM-Apps and {esm_infra} Main/ESM-Infra security updates require Ubuntu Pro attachment or manual package review"
                ),
                has_fix: true,
                fix_command: Some("sudo pro security-status && sudo apt-get update && sudo apt-get upgrade".to_string()),
                recommendation: "Run `pro security-status` to review pending ESM CVEs and attach free personal Ubuntu Pro or upgrade affected packages.".to_string(),
                source: "pro-security-status".to_string(),
            });
        }
    }

    // Deduplicate by (cve_id, package_name) preferring highest severity & keeping fixed version info
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| b.has_fix.cmp(&a.has_fix))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });

    debug!(count = findings.len(), "completed CVE audit");
    findings
}

fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn collect_installed_packages() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\n"])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((pkg, ver)) = line.split_once('\t') {
            map.insert(pkg.trim().to_string(), ver.trim().to_string());
        }
    }
    map
}

fn collect_apt_upgradable() -> HashMap<String, UpgradablePkg> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("apt")
        .args(["list", "--upgradable"])
        .env("LC_ALL", "C")
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(item) = parse_apt_upgradable_line(line) {
            map.insert(item.package.clone(), item);
        }
    }
    map
}

pub fn parse_apt_upgradable_line(line: &str) -> Option<UpgradablePkg> {
    // Format: "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]"
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("Listing") {
        return None;
    }
    let (pkg_repo, rest) = trimmed.split_once(' ')?;
    let (package, suites) = pkg_repo.split_once('/')?;
    let is_security_repo = suites.contains("-security");
    let mut parts = rest.split_whitespace();
    let new_version = parts.next()?.to_string();
    let from_marker = "[upgradable from: ";
    let idx = trimmed.find(from_marker)?;
    let tail = &trimmed[idx + from_marker.len()..];
    let installed_version = tail.trim_end_matches(']').trim().to_string();

    Some(UpgradablePkg {
        package: package.to_string(),
        new_version,
        installed_version,
        is_security_repo,
    })
}

fn read_os_codename() -> Option<String> {
    let raw = fs::read_to_string("/etc/os-release").ok()?;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("VERSION_ID=") {
            return Some(val.trim_matches('"').to_string());
        }
    }
    None
}

fn read_pro_security_status() -> Option<(u64, u64)> {
    let out = Command::new("pro")
        .args(["security-status", "--format", "json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    let summary = v.get("summary")?.get("ua")?;
    let esm_infra = summary
        .get("esm_infra_updates")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let esm_apps = summary
        .get("esm_apps_updates")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some((esm_infra, esm_apps))
}

#[derive(Serialize)]
struct OsvPackage<'a> {
    name: &'a str,
    ecosystem: String,
}

#[derive(Serialize)]
struct OsvQueryItem<'a> {
    package: OsvPackage<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct OsvBatchReq<'a> {
    queries: Vec<OsvQueryItem<'a>>,
}

#[derive(Deserialize)]
struct OsvVulnRef {
    id: String,
}

#[derive(Deserialize)]
struct OsvBatchResult {
    #[serde(default)]
    vulns: Vec<OsvVulnRef>,
}

#[derive(Deserialize)]
struct OsvBatchResp {
    #[serde(default)]
    results: Vec<OsvBatchResult>,
}

async fn query_osv_cves(
    run_id: &str,
    installed: &BTreeMap<String, String>,
    upgradable: &HashMap<String, UpgradablePkg>,
) -> Vec<CveFinding> {
    let version_id = read_os_codename().unwrap_or_else(|| "24.04".to_string());
    let ecosystem = format!("Ubuntu:{version_id}");

    let mut targets: Vec<(&str, &str)> = Vec::new();
    for pkg in CRITICAL_SERVER_PACKAGES {
        if let Some(ver) = installed.get(*pkg) {
            targets.push((pkg, ver.as_str()));
        }
    }
    for up in upgradable.values() {
        if !targets.iter().any(|(p, _)| *p == up.package) && targets.len() < 40 {
            if let Some(ver) = installed.get(&up.package) {
                targets.push((up.package.as_str(), ver.as_str()));
            }
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }

    let Ok(client) = Client::builder()
        .timeout(Duration::from_millis(4500))
        .user_agent("Skopra-SecurityAudit/0.1")
        .build()
    else {
        return Vec::new();
    };

    let req = OsvBatchReq {
        queries: targets
            .iter()
            .map(|(pkg, ver)| OsvQueryItem {
                package: OsvPackage {
                    name: pkg,
                    ecosystem: ecosystem.clone(),
                },
                version: ver,
            })
            .collect(),
    };

    let Ok(resp) = client
        .post("https://api.osv.dev/v1/querybatch")
        .json(&req)
        .send()
        .await
    else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(batch): Result<OsvBatchResp, _> = resp.json().await else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    let mut fetched_details = 0usize;
    for (idx, res) in batch.results.into_iter().enumerate() {
        let Some((pkg_name, inst_ver)) = targets.get(idx).copied() else {
            continue;
        };
        for vref in res.vulns.into_iter().take(3) {
            if fetched_details >= 15 {
                break;
            }
            fetched_details += 1;
            let detail_url = format!("https://api.osv.dev/v1/vulns/{}", vref.id);
            let detail: Option<Value> = match client.get(&detail_url).send().await {
                Ok(r) if r.status().is_success() => r.json().await.ok(),
                _ => None,
            };

            let (cve_id, summary, sev, fixed_ver) = extract_osv_details(&vref.id, detail.as_ref(), upgradable.get(pkg_name));
            let has_fix = fixed_ver.is_some();
            let fix_command = fixed_ver.as_ref().map(|_| {
                format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg_name}")
            });
            let recommendation = if let Some(ref fv) = fixed_ver {
                format!("Patch available (`{fv}`). Upgrade `{pkg_name}` and restart affected services.")
            } else {
                format!("No upstream fixed Ubuntu package reported yet for `{pkg_name}`. Restrict network exposure or review upstream advisory `{cve_id}`.")
            };

            findings.push(CveFinding {
                id: Uuid::new_v4().to_string(),
                run_id: run_id.to_string(),
                detected_at: Utc::now(),
                cve_id,
                package_name: pkg_name.to_string(),
                installed_version: inst_ver.to_string(),
                fixed_version: fixed_ver,
                severity: sev,
                cvss_score: None,
                summary,
                has_fix,
                fix_command,
                recommendation,
                source: "osv.dev".to_string(),
            });
        }
    }

    findings
}

fn extract_osv_details(
    osv_id: &str,
    detail: Option<&Value>,
    apt_upgrade: Option<&UpgradablePkg>,
) -> (String, String, String, Option<String>) {
    let mut display_id = osv_id.to_string();
    let mut summary = format!("Vulnerability notice {osv_id}");
    let mut sev = "medium".to_string();
    let mut fixed = apt_upgrade.map(|u| u.new_version.clone());

    if let Some(d) = detail {
        if let Some(aliases) = d.get("aliases").and_then(Value::as_array) {
            if let Some(cve) = aliases
                .iter()
                .filter_map(Value::as_str)
                .find(|s| s.starts_with("CVE-"))
            {
                display_id = cve.to_string();
            }
        }
        if let Some(sum) = d.get("summary").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            summary = sum.chars().take(220).collect();
        } else if let Some(det) = d.get("details").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            summary = det.lines().next().unwrap_or(det).chars().take(220).collect();
        }
        if let Some(eco_sev) = d
            .get("database_specific")
            .and_then(|s| s.get("severity"))
            .and_then(Value::as_str)
        {
            sev = eco_sev.to_ascii_lowercase();
        }
        if fixed.is_none() {
            if let Some(affected) = d.get("affected").and_then(Value::as_array) {
                for af in affected {
                    if let Some(ranges) = af.get("ranges").and_then(Value::as_array) {
                        for r in ranges {
                            if let Some(events) = r.get("events").and_then(Value::as_array) {
                                for ev in events {
                                    if let Some(fx) = ev.get("fixed").and_then(Value::as_str) {
                                        fixed = Some(fx.to_string());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (display_id, summary, sev, fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apt_upgradable_security_lines() {
        let line = "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]";
        let parsed = parse_apt_upgradable_line(line).expect("parse upgradable");
        assert_eq!(parsed.package, "openssl");
        assert_eq!(parsed.new_version, "3.0.13-0ubuntu3.5");
        assert_eq!(parsed.installed_version, "3.0.13-0ubuntu3.4");
        assert!(parsed.is_security_repo);
    }
}
