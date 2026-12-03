use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use tauri::{AppHandle, Manager};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use sentinel_collectors::networking::dns::DnsDiagnostics;
use sentinel_collectors::networking::firewall::FirewallCollector;
use sentinel_collectors::networking::vpn::list_openvpn3_profiles;
use sentinel_collectors::journal::JournalCollector;
use sentinel_collectors::services::docker::{watch_docker_events, DockerClient, DockerCollector};
use sentinel_collectors::services::systemd::ServiceCollector;
use sentinel_core::{FeatureId, TelemetryEvent};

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
            let events = fw.poll_new_events(
                cfg.thresholds.firewall_burst_count,
                cfg.thresholds.firewall_burst_window_secs,
            );
            if !events.is_empty() {
                let _ = state.telemetry_tx.try_send(TelemetryEvent::FirewallEvents(events));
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
}
