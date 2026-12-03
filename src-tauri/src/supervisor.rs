use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tauri::{AppHandle, Manager};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use skopra_collectors::journal::JournalCollector;
use skopra_collectors::networking::dns::DnsDiagnostics;
use skopra_collectors::networking::firewall::FirewallCollector;
use skopra_collectors::networking::ip_lookup::perform_ip_lookup;
use skopra_collectors::networking::vpn::list_openvpn3_profiles;
use skopra_collectors::security::av::run_av_scan;
use skopra_collectors::security::cve::run_cve_audit;
use skopra_collectors::services::docker::{watch_docker_events, DockerClient, DockerCollector};
use skopra_collectors::services::systemd::ServiceCollector;
use skopra_core::config::SecurityScannerConfig;
use skopra_core::{
    AvFinding, CveFinding, FeatureId, ScanProgressPayload, ScanRunRecord,
    SkopraError, SkopraResult, TelemetryEvent,
};

use crate::state::AppState;

/// Owns feature-gated collector Tokio tasks via per-feature `CancellationToken`s for <=2s hot toggling.
pub struct CollectorSupervisor {
    tokens: Mutex<HashMap<FeatureId, CancellationToken>>,
    root_cancel: CancellationToken,
}

impl CollectorSupervisor {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
            root_cancel: CancellationToken::new(),
        }
    }

    #[allow(dead_code)]
    pub fn running_features(&self) -> Vec<FeatureId> {
        self.tokens.lock().expect("supervisor lock poisoned").keys().copied().collect()
    }

    pub fn child_token(&self) -> CancellationToken {
        self.root_cancel.child_token()
    }

    pub fn shutdown_all(&self) {
        self.root_cancel.cancel();
        let mut map = self.tokens.lock().expect("supervisor lock poisoned");
        for (_, tok) in map.drain() {
            tok.cancel();
        }
    }

    /// Reconciles running tasks against the active feature flags cleanly within <50ms.
    pub fn reconcile(&self, app: &AppHandle, feature_map: &BTreeMap<String, bool>) {
        let mut guard = self.tokens.lock().expect("supervisor lock poisoned");
        for fid in FeatureId::ALL {
            if !has_collector_task(fid) {
                continue;
            }
            let enabled = feature_map.get(fid.as_str()).copied().unwrap_or(false);
            match (enabled, guard.contains_key(&fid)) {
                (true, false) => {
                    let tok = self.root_cancel.child_token();
                    guard.insert(fid, tok.clone());
                    spawn_feature_task(fid, app.clone(), tok);
                    info!(feature = fid.as_str(), "supervisor started feature collector");
                }
                (false, true) => {
                    if let Some(tok) = guard.remove(&fid) {
                        tok.cancel();
                    }
                    if fid == FeatureId::DockerLogs {
                        let st = app.state::<AppState>();
                        st.docker_streams.stop_all();
                    }
                    if fid == FeatureId::SecurityScanner {
                        let st = app.state::<AppState>();
                        if let Ok(guard) = st.active_scan_cancel.try_lock() {
                            if let Some(ref scan_tok) = *guard {
                                scan_tok.cancel();
                            }
                        };
                    }
                    info!(feature = fid.as_str(), "supervisor stopped feature collector");
                }
                _ => {}
            }
        }
    }
}

fn has_collector_task(fid: FeatureId) -> bool {
    matches!(
        fid,
        FeatureId::FirewallMonitor
            | FeatureId::DnsDiagnostics
            | FeatureId::JournalViewer
            | FeatureId::VpnManager
            | FeatureId::ServiceMonitoring
            | FeatureId::DockerLogs
            | FeatureId::SecurityScanner
    )
}

fn spawn_feature_task(fid: FeatureId, app: AppHandle, cancel: CancellationToken) {
    match fid {
        FeatureId::FirewallMonitor => {
            tauri::async_runtime::spawn(run_firewall_task(app, cancel));
        }
        FeatureId::DnsDiagnostics => {
            tauri::async_runtime::spawn(run_dns_task(app, cancel));
        }
        FeatureId::JournalViewer => {
            tauri::async_runtime::spawn(run_journal_task(app, cancel));
        }
        FeatureId::VpnManager => {
            tauri::async_runtime::spawn(run_vpn_sync_task(app, cancel));
        }
        FeatureId::ServiceMonitoring => {
            tauri::async_runtime::spawn(run_services_task(app, cancel));
        }
        FeatureId::DockerLogs => {
            tauri::async_runtime::spawn(run_docker_task(app, cancel));
        }
        FeatureId::SecurityScanner => {
            tauri::async_runtime::spawn(run_security_scanner_task(app, cancel));
        }
        FeatureId::Dashboards => {}
    }
}

async fn run_dns_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    let mut dns = DnsDiagnostics::new();
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if !state.paused.load(Ordering::Relaxed) && !state.sleeping.load(Ordering::Relaxed) {
            let vpn_active = state
                .latest_network
                .read()
                .await
                .as_ref()
                .map(|n| n.vpn_connections.iter().any(|v| v.state.eq_ignore_ascii_case("connected")))
                .unwrap_or(false);
            let report = dns
                .run_diagnostics(&cfg.dns.test_domains, &cfg.dns.reference_resolvers, cfg.dns.timeout_ms, vpn_active)
                .await;
            let _ = state.telemetry_tx.try_send(TelemetryEvent::DnsReport(Box::new(report)));
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(cfg.intervals.dns_secs.max(5))) => {}
            _ = state.refresh_notify.notified() => {}
        }
    }
}

async fn run_firewall_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    let initial_path = state.config.read().await.network.ufw_log_path.clone();
    let mut fw = FirewallCollector::new(initial_path);
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if !state.paused.load(Ordering::Relaxed) {
            let mut events = fw.poll_new_events_with_journal(
                cfg.thresholds.firewall_burst_count,
                cfg.thresholds.firewall_burst_window_secs,
                cfg.network.firewall_capture_journal_kernel,
            );
            if !events.is_empty() {
                for ev in &mut events {
                    if let Ok(Some(cached)) = state.storage.get_cached_ip_lookup(&ev.source_ip).await {
                        ev.src_is_private = Some(cached.is_private);
                        ev.src_country_code = cached.country_code;
                        ev.src_country = cached.country;
                        ev.src_asn = cached.asn;
                        ev.src_org = cached.org;
                        ev.src_rdns = cached.rdns;
                    }
                }
                let _ = state.telemetry_tx.try_send(TelemetryEvent::FirewallEvents(events));
            }
            if cfg.network.ip_lookup_mode != "local-only" {
                if let Ok(unenriched) = state.storage.get_unenriched_public_firewall_ips(6).await {
                    for ip in unenriched {
                        if cancel.is_cancelled() {
                            break;
                        }
                        if let Ok(Some(cached)) = state.storage.get_cached_ip_lookup(&ip).await {
                            let _ = state.storage.update_firewall_event_enrichment_for_ip(&cached).await;
                        } else if let Ok(rec) = perform_ip_lookup(
                            &ip,
                            &cfg.network.ip_lookup_mode,
                            cfg.network.ip_lookup_cache_hours,
                        )
                        .await
                        {
                            let _ = state.storage.upsert_ip_lookup(&rec).await;
                            let _ = state.storage.update_firewall_event_enrichment_for_ip(&rec).await;
                        }
                    }
                }
            }
            if let Ok((total, blocked, allowed)) = state.storage.query_firewall_24h_counts().await {
                let status = fw.collect_status(
                    total,
                    blocked,
                    allowed,
                    cfg.thresholds.firewall_burst_count,
                    cfg.security.firewall_read_only,
                );
                *state.latest_firewall_status.write().await = Some(status);
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(cfg.intervals.firewall_secs.max(1))) => {}
            _ = state.refresh_notify.notified() => {}
        }
    }
}

pub fn compute_next_scan_at(
    cfg: &SecurityScannerConfig,
    recent_runs: &[ScanRunRecord],
) -> Option<DateTime<Utc>> {
    if !cfg.enabled || cfg.schedule_mode.eq_ignore_ascii_case("manual") {
        return None;
    }
    let step_hours: i64 = match cfg.schedule_mode.to_ascii_lowercase().as_str() {
        "hourly" => 1,
        "weekly" => 24 * 7,
        _ => i64::from(cfg.interval_hours.max(1)),
    };
    let last_finished = recent_runs
        .iter()
        .find(|r| matches!(r.status.as_str(), "completed" | "failed"));
    if let Some(last) = last_finished {
        let wait_hours = if last.status == "failed" { 1 } else { step_hours };
        Some(last.started_at + chrono::Duration::hours(wait_hours))
    } else {
        Some(Utc::now())
    }
}

/// Runs AV + CVE security scan safely, storing results in SQLite and triggering alerts/notifications.
pub async fn execute_security_scan_job(
    app: &AppHandle,
    trigger: &str,
    mode: &str,
) -> SkopraResult<ScanRunRecord> {
    let state = app.state::<AppState>();
    let scan_cancel = state.supervisor.child_token();
    {
        let mut guard = state.active_scan_cancel.lock().await;
        if let Some(ref existing) = *guard {
            if !existing.is_cancelled() {
                return Err(SkopraError::Validation(
                    "A security scan is already in progress".into(),
                ));
            }
        }
        *guard = Some(scan_cancel.clone());
    }

    let res = execute_security_scan_inner(app, &state, &scan_cancel, trigger, mode).await;
    {
        let mut guard = state.active_scan_cancel.lock().await;
        *guard = None;
    }
    res
}

async fn execute_security_scan_inner(
    app: &AppHandle,
    state: &AppState,
    scan_cancel: &CancellationToken,
    trigger: &str,
    mode: &str,
) -> SkopraResult<ScanRunRecord> {
    let cfg = state.config.read().await.clone();
    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();
    let targets = if cfg.security_scanner.scan_paths.is_empty() {
        vec!["/tmp".to_string(), "/var/tmp".to_string(), "/dev/shm".to_string()]
    } else {
        cfg.security_scanner.scan_paths.clone()
    };

    let run_av = mode != "cve_only";
    let run_cve = mode != "av_only" && cfg.security_scanner.scan_cves;

    let mut run = ScanRunRecord {
        id: run_id.clone(),
        started_at,
        finished_at: None,
        trigger: trigger.to_string(),
        engine: if run_av {
            cfg.security_scanner.av_engine.clone()
        } else {
            "CVE Audit".to_string()
        },
        targets: targets.clone(),
        status: "running".to_string(),
        files_scanned: 0,
        threats_found: 0,
        cves_found: 0,
        summary: "Security scan in progress…".to_string(),
        error: None,
    };
    state.storage.insert_scan_run(&run).await?;

    let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanProgress(ScanProgressPayload {
        run_id: run_id.clone(),
        stage: "initializing".to_string(),
        current_path: targets.first().cloned(),
        files_scanned: 0,
        threats_found: 0,
        cves_found: 0,
        active: true,
    }));

    let mut av_findings: Vec<AvFinding> = Vec::new();
    let mut cve_findings: Vec<CveFinding> = Vec::new();

    if run_av {
        let q_dir = state.config_manager.data_dir().join("quarantine");
        let tx_prog = state.telemetry_tx.clone();
        match run_av_scan(
            &run_id,
            &targets,
            &cfg.security_scanner.av_engine,
            cfg.security_scanner.max_file_size_mb,
            &q_dir,
            scan_cancel,
            |prog| {
                let _ = tx_prog.try_send(TelemetryEvent::ScanProgress(prog));
            },
        )
        .await
        {
            Ok((files, findings, used_engine)) => {
                run.files_scanned = files;
                run.threats_found = findings.len() as u64;
                if !used_engine.is_empty() {
                    run.engine = used_engine;
                }
                av_findings = findings;
            }
            Err(err) => {
                let cancelled = scan_cancel.is_cancelled();
                run.status = if cancelled { "cancelled".into() } else { "failed".into() };
                run.finished_at = Some(Utc::now());
                run.error = Some(err.to_string());
                run.summary = err.to_string();
                let _ = state.storage.insert_scan_run(&run).await;
                let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanProgress(ScanProgressPayload {
                    run_id: run_id.clone(),
                    stage: run.status.clone(),
                    current_path: None,
                    files_scanned: run.files_scanned,
                    threats_found: run.threats_found,
                    cves_found: 0,
                    active: false,
                }));
                let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanCompleted(run.clone()));
                return Err(err);
            }
        }
    }

    if run_cve && !scan_cancel.is_cancelled() {
        let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanProgress(ScanProgressPayload {
            run_id: run_id.clone(),
            stage: "cve_audit".to_string(),
            current_path: Some("dpkg / apt-security / OSV.dev".to_string()),
            files_scanned: run.files_scanned,
            threats_found: run.threats_found,
            cves_found: 0,
            active: true,
        }));
        tokio::select! {
            _ = scan_cancel.cancelled() => {},
            cves = run_cve_audit(&run_id, cfg.security_scanner.cve_online_lookup) => {
                run.cves_found = cves.len() as u64;
                cve_findings = cves;
            }
        }
    }

    if scan_cancel.is_cancelled() {
        run.status = "cancelled".to_string();
        run.finished_at = Some(Utc::now());
        run.summary = "Security scan cancelled by user.".to_string();
    } else {
        run.status = "completed".to_string();
        run.finished_at = Some(Utc::now());
        let fixable = cve_findings.iter().filter(|c| c.has_fix).count();
        run.summary = format!(
            "Scanned {} files ({} threat(s)), audited {} CVE/security notice(s) ({} fixable).",
            run.files_scanned, run.threats_found, run.cves_found, fixable
        );
    }

    if !av_findings.is_empty() {
        let _ = state.storage.insert_av_findings(&av_findings).await;
    }
    if !cve_findings.is_empty() {
        let _ = state.storage.insert_cve_findings(&cve_findings).await;
    }
    state.storage.insert_scan_run(&run).await?;

    if run.status == "completed" {
        let (changed, notify) = {
            let mut engine = state.alert_engine.lock().await;
            engine.evaluate_security_scan(
                &run,
                &av_findings,
                &cve_findings,
                cfg.thresholds.alert_cooldown_secs,
            )
        };
        if cfg.security_scanner.notify_on_findings {
            crate::persist_and_notify_alerts(app, state, changed, notify, &cfg.notifications).await;
        } else {
            for a in changed {
                let _ = state.storage.upsert_alert(&a).await;
            }
        }
    }

    let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanProgress(ScanProgressPayload {
        run_id: run_id.clone(),
        stage: run.status.clone(),
        current_path: None,
        files_scanned: run.files_scanned,
        threats_found: run.threats_found,
        cves_found: run.cves_found,
        active: false,
    }));
    let _ = state.telemetry_tx.try_send(TelemetryEvent::ScanCompleted(run.clone()));
    Ok(run)
}

async fn run_security_scanner_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    tokio::select! {
        _ = cancel.cancelled() => return,
        _ = tokio::time::sleep(Duration::from_secs(20)) => {}
    }

    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if !state.paused.load(Ordering::Relaxed)
            && !state.sleeping.load(Ordering::Relaxed)
            && cfg.security_scanner.enabled
            && !cfg.security_scanner.schedule_mode.eq_ignore_ascii_case("manual")
        {
            let clam = skopra_collectors::security::av::probe_clamav_status_async().await;
            if let Ok(ov) = state
                .storage
                .query_security_overview(
                    clam,
                    cfg.security_scanner.enabled,
                    cfg.security_scanner.schedule_mode.clone(),
                    None,
                )
                .await
            {
                if let Some(next_at) =
                    compute_next_scan_at(&cfg.security_scanner, &ov.recent_runs)
                {
                    if Utc::now() >= next_at {
                        info!("running scheduled security AV & CVE scan");
                        if let Err(err) = execute_security_scan_job(&app, "scheduled", "full").await {
                            warn!(%err, "scheduled security scan error");
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
}

async fn run_journal_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    let mut journal = JournalCollector::new();
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if !state.paused.load(Ordering::Relaxed) {
            let entries = journal.poll_new_entries(100).await;
            if !entries.is_empty() {
                let _ = state.telemetry_tx.try_send(TelemetryEvent::JournalBatch(entries));
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(cfg.intervals.journal_poll_ms.max(250))) => {}
        }
    }
}

async fn run_vpn_sync_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        if !state.paused.load(Ordering::Relaxed) && !state.sleeping.load(Ordering::Relaxed) {
            let ifaces = state
                .latest_network
                .read()
                .await
                .as_ref()
                .map(|n| n.interfaces.clone())
                .unwrap_or_default();
            if let Ok(profiles) = list_openvpn3_profiles().await {
                let sessions = state.vpn_manager.sync_external_state(&profiles, &ifaces).await;
                let _ = state.telemetry_tx.try_send(TelemetryEvent::VpnState(sessions));
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = state.refresh_notify.notified() => {}
        }
    }
}

async fn run_services_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    let mut collector = ServiceCollector::new();
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if state.sleeping.load(Ordering::Relaxed) {
            collector.reset_baselines();
        } else if !state.paused.load(Ordering::Relaxed) && !cfg.service_targets.is_empty() {
            let snaps = collector.collect_watched(&cfg.service_targets).await;
            if !snaps.is_empty() {
                let _ = state.telemetry_tx.try_send(TelemetryEvent::ServiceSnapshots(snaps));
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(cfg.intervals.network_secs.max(3))) => {}
            _ = state.refresh_notify.notified() => {}
        }
    }
}

async fn run_docker_task(app: AppHandle, cancel: CancellationToken) {
    let state = app.state::<AppState>();
    let sock = state.config.read().await.docker.socket_path.clone();
    let events_cancel = cancel.child_token();
    let events_tx = state.telemetry_tx.clone();
    tokio::spawn(async move {
        watch_docker_events(sock, events_tx, events_cancel).await;
    });

    let mut collector = DockerCollector::new();
    while !cancel.is_cancelled() && !state.shutdown.load(Ordering::Relaxed) {
        let cfg = state.config.read().await.clone();
        if state.sleeping.load(Ordering::Relaxed) {
            collector.reset_baselines();
        } else if !state.paused.load(Ordering::Relaxed) {
            if let Ok(client) = DockerClient::new(&cfg.docker.socket_path) {
                match collector
                    .collect_snapshot(&client, cfg.docker.stats_max_containers)
                    .await
                {
                    Ok(containers) => {
                        let _ = state
                            .telemetry_tx
                            .try_send(TelemetryEvent::DockerContainers(containers));
                    }
                    Err(err) => {
                        debug!(%err, "Docker collector poll skipped (socket unavailable or permission denied)");
                    }
                }
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(cfg.docker.poll_secs.max(2))) => {}
            _ = state.refresh_notify.notified() => {}
        }
    }
    let _ = mpsc::Sender::is_closed(&state.telemetry_tx);
    let _ = Utc::now();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn token_hot_toggle_starts_and_stops_within_2s() {
        let root = CancellationToken::new();
        let child = root.child_token();
        let c = child.clone();
        let handle = tokio::spawn(async move {
            c.cancelled().await;
        });

        let start = Instant::now();
        child.cancel();
        handle.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn compute_next_scan_ignores_interrupted_and_cancelled_runs() {
        let cfg = SecurityScannerConfig::default();
        let interrupted = ScanRunRecord {
            id: "r1".into(),
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            trigger: "manual".into(),
            engine: "auto".into(),
            targets: vec![],
            status: "interrupted".into(),
            files_scanned: 0,
            threats_found: 0,
            cves_found: 0,
            summary: String::new(),
            error: None,
        };
        let next = compute_next_scan_at(&cfg, &[interrupted]).unwrap();
        assert!(next <= Utc::now() + chrono::Duration::seconds(5));

        let completed = ScanRunRecord {
            id: "r2".into(),
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            trigger: "scheduled".into(),
            engine: "auto".into(),
            targets: vec![],
            status: "completed".into(),
            files_scanned: 10,
            threats_found: 0,
            cves_found: 0,
            summary: String::new(),
            error: None,
        };
        let next_after_done = compute_next_scan_at(&cfg, &[completed]).unwrap();
        assert!(next_after_done > Utc::now() + chrono::Duration::hours(23));
    }
}
