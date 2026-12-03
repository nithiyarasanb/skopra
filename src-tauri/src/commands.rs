use std::path::PathBuf;
use std::sync::atomic::Ordering;

use chrono::{Duration, Utc};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use skopra_alerts::NotificationRequest;
use skopra_collectors::journal::JournalCollector;
use skopra_collectors::metric_catalog::build_metric_catalog;
use skopra_collectors::networking::dns::DnsDiagnostics;
use skopra_collectors::networking::firewall::FirewallCollector;
use skopra_collectors::networking::ip_lookup::perform_ip_lookup;
use skopra_collectors::networking::vpn::{
    import_openvpn3_profile, list_openvpn3_profiles, open_https_url_in_browser,
    remove_openvpn3_profile,
};
use skopra_collectors::security::av::{probe_clamav_status_async, quarantine_threat_file};
use skopra_collectors::services::docker::DockerClient;
use skopra_collectors::services::systemd::discover_systemd_services;
use skopra_core::config::set_private_file_perms;
use skopra_core::validation::{
    validate_export_path, validate_firewall_logql, validate_https_url, validate_search_query,
    validate_systemd_unit,
};
use skopra_core::{
    mask_secrets, AlertRecord, AlertSeverity, AuthStatus, AuthorLicenseInfo, AvFinding,
    CommandError, DashboardDef, DnsDiagnosticReport, DockerContainerDetail, DockerContainerInfo,
    DockerEventRecord, DockerExportFormat, DockerLogLine, DockerStatusDto, FeatureId,
    FeatureStateDto, FirewallEvent, FirewallIpSummary, FirewallQueryResult, FirewallStatus,
    IpLookupRecord, JournalEntry, JournalRetentionInfo, MetricCatalogEntry, MetricHistoryPoint,
    MetricQueryRequest, MetricSeriesResult, NetworkEvent, NetworkSnapshot,
    NotificationCapabilitiesStatus, NotificationCategory, NotificationTestOutcome,
    OpenVpn3AuthPrompt, OpenVpn3ProfileInfo, ScanRunRecord, SecurityOverviewDto, ServiceDetail,
    ServiceSnapshot, ServiceUnitCandidate, SkopraConfig, SkopraError, StorageStats,
    SystemSnapshotBundle, VpnEventRecord, VpnSessionInfo,
};
use skopra_storage::{
    query_firewall_explorer, DashboardStore, HistoricalMetricsEngine, RetentionManager,
};

use crate::autostart::set_autostart_enabled;
use crate::state::AppState;
use crate::supervisor::{compute_next_scan_at, execute_security_scan_job};
use crate::tray::rebuild_tray_menu;

/// Declarative authoritative registry of all Tauri IPC commands and their Auth/Feature policy.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub struct CommandGuardSpec {
    pub name: &'static str,
    pub requires_session: bool,
    pub feature: Option<FeatureId>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub const COMMAND_GUARDS: &[CommandGuardSpec] = &[
    // Auth allow-listed (must remain reachable while locked or unset)
    CommandGuardSpec { name: "get_auth_status", requires_session: false, feature: None },
    CommandGuardSpec { name: "set_initial_password", requires_session: false, feature: None },
    CommandGuardSpec { name: "login", requires_session: false, feature: None },
    // Auth management (session required)
    CommandGuardSpec { name: "logout", requires_session: true, feature: None },
    CommandGuardSpec { name: "lock_app", requires_session: true, feature: None },
    CommandGuardSpec { name: "change_password", requires_session: true, feature: None },
    CommandGuardSpec { name: "set_idle_lock", requires_session: true, feature: None },
    CommandGuardSpec { name: "set_auth_required", requires_session: true, feature: None },
    // Core system, storage & config
    CommandGuardSpec { name: "get_initial_state", requires_session: true, feature: None },
    CommandGuardSpec { name: "refresh_all", requires_session: true, feature: None },
    CommandGuardSpec { name: "toggle_collection_paused", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_metric_history", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_alerts", requires_session: true, feature: None },
    CommandGuardSpec { name: "acknowledge_alert", requires_session: true, feature: None },
    CommandGuardSpec { name: "resolve_alert", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_config", requires_session: true, feature: None },
    CommandGuardSpec { name: "update_config", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_storage_stats", requires_session: true, feature: None },
    CommandGuardSpec { name: "run_retention_cleanup", requires_session: true, feature: None },
    CommandGuardSpec { name: "backup_database", requires_session: true, feature: None },
    CommandGuardSpec { name: "restore_database", requires_session: true, feature: None },
    CommandGuardSpec { name: "set_autostart", requires_session: true, feature: None },
    // Feature toggles
    CommandGuardSpec { name: "get_features", requires_session: true, feature: None },
    CommandGuardSpec { name: "set_feature", requires_session: true, feature: None },
    CommandGuardSpec { name: "delete_feature_data", requires_session: true, feature: None },
    CommandGuardSpec { name: "dismiss_new_features_notice", requires_session: true, feature: None },
    // Notifications
    CommandGuardSpec { name: "get_notification_status", requires_session: true, feature: None },
    CommandGuardSpec { name: "send_test_notification", requires_session: true, feature: None },
    CommandGuardSpec { name: "snooze_notifications", requires_session: true, feature: None },
    CommandGuardSpec { name: "mute_notifications", requires_session: true, feature: None },
    // Firewall & IP Lookup Explorer
    CommandGuardSpec { name: "get_firewall_events", requires_session: true, feature: Some(FeatureId::FirewallMonitor) },
    CommandGuardSpec { name: "get_firewall_ip_summaries", requires_session: true, feature: Some(FeatureId::FirewallMonitor) },
    CommandGuardSpec { name: "get_firewall_status", requires_session: true, feature: Some(FeatureId::FirewallMonitor) },
    CommandGuardSpec { name: "query_firewall_logs", requires_session: true, feature: Some(FeatureId::FirewallMonitor) },
    CommandGuardSpec { name: "export_firewall_logs", requires_session: true, feature: Some(FeatureId::FirewallMonitor) },
    CommandGuardSpec { name: "lookup_ip_info", requires_session: true, feature: None },
    // DNS
    CommandGuardSpec { name: "run_dns_diagnostics", requires_session: true, feature: Some(FeatureId::DnsDiagnostics) },
    CommandGuardSpec { name: "get_dns_history", requires_session: true, feature: Some(FeatureId::DnsDiagnostics) },
    // Network & passive OpenVPN3 profiles (always enabled on Network page)
    CommandGuardSpec { name: "get_network_snapshot", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_network_events", requires_session: true, feature: None },
    CommandGuardSpec { name: "list_openvpn3_profiles_cmd", requires_session: true, feature: None },
    CommandGuardSpec { name: "import_openvpn3_profile_cmd", requires_session: true, feature: None },
    CommandGuardSpec { name: "remove_openvpn3_profile_cmd", requires_session: true, feature: None },
    // VPN Manager (Phase 13, gated by VpnManager)
    CommandGuardSpec { name: "get_vpn_sessions", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "get_vpn_events", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "connect_openvpn3_profile_cmd", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "disconnect_openvpn3_profile_cmd", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "cancel_vpn_connect_cmd", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "get_vpn_oauth_url_cmd", requires_session: true, feature: Some(FeatureId::VpnManager) },
    CommandGuardSpec { name: "open_vpn_oauth_url_cmd", requires_session: true, feature: Some(FeatureId::VpnManager) },
    // Journal Logs
    CommandGuardSpec { name: "query_journal_logs", requires_session: true, feature: Some(FeatureId::JournalViewer) },
    CommandGuardSpec { name: "export_journal_logs", requires_session: true, feature: Some(FeatureId::JournalViewer) },
    CommandGuardSpec { name: "get_journal_retention_info", requires_session: true, feature: Some(FeatureId::JournalViewer) },
    // Service Monitoring (Phase 15)
    CommandGuardSpec { name: "get_service_list", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    CommandGuardSpec { name: "discover_services", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    CommandGuardSpec { name: "save_service_target", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    CommandGuardSpec { name: "delete_service_target", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    CommandGuardSpec { name: "get_service_snapshots", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    CommandGuardSpec { name: "get_service_detail", requires_session: true, feature: Some(FeatureId::ServiceMonitoring) },
    // Dashboards & Metric Query (Phase 15)
    CommandGuardSpec { name: "get_metric_catalog", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "query_metrics", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "list_dashboards", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "get_dashboard", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "save_dashboard", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "duplicate_dashboard", requires_session: true, feature: Some(FeatureId::Dashboards) },
    CommandGuardSpec { name: "delete_dashboard", requires_session: true, feature: Some(FeatureId::Dashboards) },
    // Docker Logs & Containers (Phase 18)
    CommandGuardSpec { name: "get_docker_status", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "list_docker_containers", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "get_docker_container_detail", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "start_docker_log_stream", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "stop_docker_log_stream", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "set_docker_log_paused", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "export_docker_logs", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    CommandGuardSpec { name: "get_docker_events", requires_session: true, feature: Some(FeatureId::DockerLogs) },
    // Author, License & Antivirus / CVE Security Scanner
    CommandGuardSpec { name: "get_author_license", requires_session: true, feature: None },
    CommandGuardSpec { name: "get_security_overview", requires_session: true, feature: Some(FeatureId::SecurityScanner) },
    CommandGuardSpec { name: "run_security_scan", requires_session: true, feature: Some(FeatureId::SecurityScanner) },
    CommandGuardSpec { name: "cancel_security_scan", requires_session: true, feature: Some(FeatureId::SecurityScanner) },
    CommandGuardSpec { name: "quarantine_av_finding", requires_session: true, feature: Some(FeatureId::SecurityScanner) },
    CommandGuardSpec { name: "apply_cve_fix", requires_session: true, feature: Some(FeatureId::SecurityScanner) },
];

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitialStateDto {
    pub system: Option<SystemSnapshotBundle>,
    pub network: Option<NetworkSnapshot>,
    pub dns: Option<DnsDiagnosticReport>,
    pub firewall_status: Option<FirewallStatus>,
    pub services: Vec<ServiceSnapshot>,
    pub vpn_sessions: Vec<VpnSessionInfo>,
    pub alerts: Vec<AlertRecord>,
    pub config: SkopraConfig,
    pub features: Vec<FeatureStateDto>,
    pub storage: StorageStats,
    pub paused: bool,
}

fn require_confirmed(confirmed: bool, message: &str) -> Result<(), CommandError> {
    if !confirmed {
        return Err(SkopraError::ConfirmationRequired(message.to_string()).into());
    }
    Ok(())
}

fn perform_lock_cleanup(app: &AppHandle, state: &AppState) -> AuthStatus {
    state.docker_streams.stop_all();
    state.vpn_manager.clear_sensitive_urls();
    state.auth_manager.lock();
    let status = state.auth_manager.status();
    let _ = app.emit("telemetry://auth", &status);
    status
}

// ---------- Phase 14 Auth Commands ----------

#[tauri::command]
pub async fn get_auth_status(state: State<'_, AppState>) -> Result<AuthStatus, CommandError> {
    Ok(state.auth_manager.status())
}

#[tauri::command]
pub async fn set_initial_password(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<AuthStatus, CommandError> {
    let status = state
        .auth_manager
        .set_initial_password(Zeroizing::new(password))?;
    let _ = app.emit("telemetry://auth", &status);
    Ok(status)
}

#[tauri::command]
pub async fn login(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<AuthStatus, CommandError> {
    let status = state.auth_manager.login(Zeroizing::new(password))?;
    let _ = app.emit("telemetry://auth", &status);
    Ok(status)
}

#[tauri::command]
pub async fn logout(app: AppHandle, state: State<'_, AppState>) -> Result<AuthStatus, CommandError> {
    state.guard(None)?;
    Ok(perform_lock_cleanup(&app, &state))
}

#[tauri::command]
pub async fn lock_app(app: AppHandle, state: State<'_, AppState>) -> Result<AuthStatus, CommandError> {
    state.guard(None)?;
    Ok(perform_lock_cleanup(&app, &state))
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
    confirmed: bool,
) -> Result<(), CommandError> {
    state.guard(None)?;
    require_confirmed(confirmed, "Confirm changing the local Skopra unlock password.")?;
    state
        .auth_manager
        .change_password(Zeroizing::new(current_password), Zeroizing::new(new_password))?;
    Ok(())
}

#[tauri::command]
pub async fn set_idle_lock(
    app: AppHandle,
    state: State<'_, AppState>,
    minutes: u32,
    confirmed: bool,
) -> Result<AuthStatus, CommandError> {
    state.guard(None)?;
    require_confirmed(confirmed, "Confirm updating idle auto-lock minutes.")?;
    let mut cfg = state.config.write().await;
    cfg.auth.idle_lock_minutes = minutes;
    cfg.validate()?;
    state.config_manager.save(&cfg)?;
    state
        .auth_manager
        .update_policy(cfg.auth.required, cfg.auth.idle_lock_minutes);
    let status = state.auth_manager.status();
    let _ = app.emit("telemetry://auth", &status);
    Ok(status)
}

#[tauri::command]
pub async fn set_auth_required(
    app: AppHandle,
    state: State<'_, AppState>,
    required: bool,
    current_password: Option<String>,
    confirmed: bool,
) -> Result<AuthStatus, CommandError> {
    state.guard(None)?;
    require_confirmed(confirmed, "Confirm changing local login requirement policy.")?;
    if !required {
        let pw = current_password.ok_or_else(|| {
            SkopraError::Validation("Current password is required to disable local login.".into())
        })?;
        state
            .auth_manager
            .verify_current_password(Zeroizing::new(pw))?;
    }
    let mut cfg = state.config.write().await;
    cfg.auth.required = required;
    state.config_manager.save(&cfg)?;
    state
        .auth_manager
        .update_policy(cfg.auth.required, cfg.auth.idle_lock_minutes);
    let status = state.auth_manager.status();
    let _ = app.emit("telemetry://auth", &status);
    Ok(status)
}

// ---------- Core / System / Alerts / Storage Commands ----------

#[tauri::command]
pub async fn get_initial_state(state: State<'_, AppState>) -> Result<InitialStateDto, CommandError> {
    state.guard(None)?;
    let config = state.config.read().await.clone();
    let system = state.latest_system.read().await.clone();
    let network = state.latest_network.read().await.clone();
    let dns = if state.feature_manager.is_enabled(FeatureId::DnsDiagnostics) {
        state.latest_dns.read().await.clone()
    } else {
        None
    };
    let firewall_status = if state.feature_manager.is_enabled(FeatureId::FirewallMonitor) {
        state.latest_firewall_status.read().await.clone()
    } else {
        None
    };
    let services = if state.feature_manager.is_enabled(FeatureId::ServiceMonitoring) {
        state.latest_services.read().await.clone()
    } else {
        Vec::new()
    };
    let vpn_sessions = if state.feature_manager.is_enabled(FeatureId::VpnManager) {
        state.vpn_manager.list_sessions()
    } else {
        Vec::new()
    };
    let alerts = state.alert_engine.lock().await.list_alerts();
    let features = state.feature_manager.snapshot_dtos();
    let storage = RetentionManager::stats(
        &state.storage,
        config.retention.retention_days,
        config.retention.max_db_size_mb,
    )
    .await?;

    Ok(InitialStateDto {
        system,
        network,
        dns,
        firewall_status,
        services,
        vpn_sessions,
        alerts,
        config,
        features,
        storage,
        paused: state.paused.load(Ordering::Relaxed),
    })
}

#[tauri::command]
pub async fn refresh_all(state: State<'_, AppState>) -> Result<(), CommandError> {
    state.guard(None)?;
    state.refresh_notify.notify_waiters();
    Ok(())
}

#[tauri::command]
pub async fn toggle_collection_paused(
    app: AppHandle,
    state: State<'_, AppState>,
    paused: bool,
) -> Result<bool, CommandError> {
    state.guard(None)?;
    state.paused.store(paused, Ordering::Relaxed);
    let _ = app.emit("telemetry://paused", paused);
    Ok(paused)
}

#[tauri::command]
pub async fn get_metric_history(
    state: State<'_, AppState>,
    hours: u32,
) -> Result<Vec<MetricHistoryPoint>, CommandError> {
    state.guard(None)?;
    Ok(HistoricalMetricsEngine::query_range(&state.storage, hours, 360).await?)
}

#[tauri::command]
pub async fn get_alerts(
    state: State<'_, AppState>,
    state_filter: Option<String>,
) -> Result<Vec<AlertRecord>, CommandError> {
    state.guard(None)?;
    let all = state.alert_engine.lock().await.list_alerts();
    if let Some(ref filter) = state_filter {
        let f = filter.trim().to_ascii_lowercase();
        if !f.is_empty() && f != "all" {
            return Ok(all.into_iter().filter(|a| a.state.as_str() == f).collect());
        }
    }
    Ok(all)
}

#[tauri::command]
pub async fn acknowledge_alert(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<AlertRecord, CommandError> {
    state.guard(None)?;
    let updated = state.alert_engine.lock().await.acknowledge(&id)?;
    state.storage.upsert_alert(&updated).await?;
    let _ = app.emit("telemetry://alert", &updated);
    Ok(updated)
}

#[tauri::command]
pub async fn resolve_alert(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<AlertRecord, CommandError> {
    state.guard(None)?;
    let updated = state.alert_engine.lock().await.resolve(&id)?;
    state.storage.upsert_alert(&updated).await?;
    let _ = app.emit("telemetry://alert", &updated);
    Ok(updated)
}

#[tauri::command]
pub async fn get_config(state: State<'_, AppState>) -> Result<SkopraConfig, CommandError> {
    state.guard(None)?;
    Ok(state.config.read().await.clone())
}

#[tauri::command]
pub async fn update_config(
    state: State<'_, AppState>,
    config: SkopraConfig,
    confirmed: bool,
) -> Result<SkopraConfig, CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required before saving configuration changes.",
    )?;
    config.validate()?;
    state.config_manager.save(&config)?;
    state
        .auth_manager
        .update_policy(config.auth.required, config.auth.idle_lock_minutes);
    *state.config.write().await = config.clone();
    Ok(config)
}

#[tauri::command]
pub async fn get_storage_stats(state: State<'_, AppState>) -> Result<StorageStats, CommandError> {
    state.guard(None)?;
    let cfg = state.config.read().await;
    Ok(RetentionManager::stats(
        &state.storage,
        cfg.retention.retention_days,
        cfg.retention.max_db_size_mb,
    )
    .await?)
}

#[tauri::command]
pub async fn run_retention_cleanup(state: State<'_, AppState>) -> Result<StorageStats, CommandError> {
    state.guard(None)?;
    let cfg = state.config.read().await;
    Ok(RetentionManager::run_cleanup(
        &state.storage,
        cfg.retention.retention_days,
        cfg.retention.max_db_size_mb,
    )
    .await?)
}

#[tauri::command]
pub async fn backup_database(
    state: State<'_, AppState>,
    dest_path: String,
) -> Result<String, CommandError> {
    state.guard(None)?;
    let saved = state.storage.backup_to(&PathBuf::from(dest_path)).await?;
    Ok(saved.display().to_string())
}

#[tauri::command]
pub async fn restore_database(
    state: State<'_, AppState>,
    src_path: String,
    confirmed: bool,
) -> Result<StorageStats, CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Explicit confirmation is required before restoring SQLite database from backup.",
    )?;
    state
        .storage
        .validate_and_copy_restore(&PathBuf::from(src_path))
        .await?;
    let cfg = state.config.read().await;
    Ok(RetentionManager::stats(
        &state.storage,
        cfg.retention.retention_days,
        cfg.retention.max_db_size_mb,
    )
    .await?)
}

#[tauri::command]
pub async fn set_autostart(
    state: State<'_, AppState>,
    enabled: bool,
    confirmed: bool,
) -> Result<bool, CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required to alter XDG login autostart.",
    )?;
    let mut cfg = state.config.write().await;
    let res = set_autostart_enabled(enabled, cfg.start_minimized)?;
    cfg.autostart_enabled = res;
    state.config_manager.save(&cfg)?;
    Ok(res)
}

// ---------- Phase 16 Feature Toggles ----------

#[tauri::command]
pub async fn get_features(state: State<'_, AppState>) -> Result<Vec<FeatureStateDto>, CommandError> {
    state.guard(None)?;
    Ok(state.feature_manager.snapshot_dtos())
}

#[tauri::command]
pub async fn set_feature(
    app: AppHandle,
    state: State<'_, AppState>,
    feature_id: FeatureId,
    enabled: bool,
    confirmed: bool,
) -> Result<Vec<FeatureStateDto>, CommandError> {
    state.guard(None)?;
    require_confirmed(confirmed, "Confirm changing feature module availability.")?;
    let updated = state.feature_manager.set_enabled(feature_id, enabled);
    let map = state.feature_manager.snapshot_map();
    {
        let mut cfg = state.config.write().await;
        cfg.features = map.clone();
        state.config_manager.save(&cfg)?;
    }
    state.supervisor.reconcile(&app, &map);
    rebuild_tray_menu(&app);
    let _ = app.emit("telemetry://features", &updated);
    Ok(updated)
}

#[tauri::command]
pub async fn delete_feature_data(
    state: State<'_, AppState>,
    feature_id: FeatureId,
    confirmed: bool,
) -> Result<u64, CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Confirm permanently deleting stored history for this feature module.",
    )?;
    Ok(state.storage.delete_feature_data(feature_id).await?)
}

#[tauri::command]
pub async fn dismiss_new_features_notice(state: State<'_, AppState>) -> Result<(), CommandError> {
    state.guard(None)?;
    let mut cfg = state.config.write().await;
    cfg.new_features_notice_seen = true;
    state.config_manager.save(&cfg)?;
    Ok(())
}

// ---------- Phase 17 Notifications ----------

#[tauri::command]
pub async fn get_notification_status(
    state: State<'_, AppState>,
) -> Result<NotificationCapabilitiesStatus, CommandError> {
    state.guard(None)?;
    Ok(state.notifier.refresh_capabilities().await)
}

#[tauri::command]
pub async fn send_test_notification(
    app: AppHandle,
    state: State<'_, AppState>,
    category: Option<String>,
) -> Result<NotificationTestOutcome, CommandError> {
    state.guard(None)?;
    let cat = match category {
        Some(ref c) => NotificationCategory::from_str_id(c).ok_or_else(|| {
            SkopraError::Validation(format!("unknown notification category: {c}"))
        })?,
        None => NotificationCategory::Alerts,
    };
    let cfg = state.config.read().await.clone();
    let _ = state.notifier.refresh_capabilities().await;
    let res = state
        .notifier
        .send_with_outcome(
            NotificationRequest {
                category: cat,
                severity: AlertSeverity::Warning,
                title: "Skopra Notification Test".into(),
                body: format!("Desktop notification channel verified for '{}'.", cat.as_str()),
                target: Some("/settings".into()),
                fingerprint: format!("test:{}", cat.as_str()),
                resolved: false,
                actions: vec![
                    ("open".into(), "Open".into()),
                    ("dismiss".into(), "Dismiss".into()),
                ],
                force_bypass_filter: true,
            },
            &cfg.notifications,
            Some(&state.feature_manager),
            false,
        )
        .await;
    if let Some(t) = res.toast {
        let _ = app.emit("telemetry://toast", &t);
    }
    Ok(res.outcome)
}

#[tauri::command]
pub async fn snooze_notifications(
    state: State<'_, AppState>,
    fingerprint: String,
    minutes: u32,
) -> Result<(), CommandError> {
    state.guard(None)?;
    let mins = i64::from(minutes.clamp(1, 24 * 60));
    state
        .notifier
        .snooze_fingerprint(&fingerprint, Duration::minutes(mins));
    Ok(())
}

#[tauri::command]
pub async fn mute_notifications(
    state: State<'_, AppState>,
    until_hours: Option<u32>,
) -> Result<NotificationCapabilitiesStatus, CommandError> {
    state.guard(None)?;
    let until = until_hours.map(|h| Utc::now() + Duration::hours(i64::from(h.clamp(1, 24))));
    state.notifier.set_mute_until(until);
    Ok(state.notifier.capabilities_status())
}

// ---------- Firewall ----------

#[tauri::command]
pub async fn get_firewall_events(
    state: State<'_, AppState>,
    action: Option<String>,
    ip_filter: Option<String>,
    search: Option<String>,
    hours: Option<u32>,
    limit: Option<u32>,
) -> Result<Vec<FirewallEvent>, CommandError> {
    state.guard(Some(FeatureId::FirewallMonitor))?;
    let search_clean = match search {
        Some(ref s) if !s.trim().is_empty() => Some(validate_search_query(s)?),
        _ => None,
    };
    Ok(state
        .storage
        .query_firewall_events(
            action.as_deref(),
            ip_filter.as_deref(),
            search_clean.as_deref(),
            hours.unwrap_or(24),
            limit.unwrap_or(300),
        )
        .await?)
}

#[tauri::command]
pub async fn get_firewall_ip_summaries(
    state: State<'_, AppState>,
    hours: u32,
) -> Result<Vec<FirewallIpSummary>, CommandError> {
    state.guard(Some(FeatureId::FirewallMonitor))?;
    let cfg = state.config.read().await;
    Ok(state
        .storage
        .query_firewall_ip_summaries(
            hours,
            cfg.thresholds.firewall_burst_count,
            cfg.thresholds.firewall_burst_window_secs,
        )
        .await?)
}

#[tauri::command]
pub async fn get_firewall_status(state: State<'_, AppState>) -> Result<FirewallStatus, CommandError> {
    state.guard(Some(FeatureId::FirewallMonitor))?;
    if let Some(status) = state.latest_firewall_status.read().await.clone() {
        return Ok(status);
    }
    let cfg = state.config.read().await;
    let (total, blocked, allowed) = state.storage.query_firewall_24h_counts().await?;
    let collector = FirewallCollector::new(&cfg.network.ufw_log_path);
    Ok(collector.collect_status(
        total,
        blocked,
        allowed,
        cfg.thresholds.firewall_burst_count,
        cfg.security.firewall_read_only,
    ))
}

#[tauri::command]
pub async fn query_firewall_logs(
    state: State<'_, AppState>,
    query: String,
    hours: Option<u32>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<u32>,
) -> Result<FirewallQueryResult, CommandError> {
    state.guard(Some(FeatureId::FirewallMonitor))?;
    let _ = validate_firewall_logql(&query)?;
    let end_dt = to
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let start_dt = from
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| end_dt - Duration::hours(i64::from(hours.unwrap_or(24).clamp(1, 720))));

    Ok(query_firewall_explorer(
        &state.storage,
        &query,
        start_dt,
        end_dt,
        limit.unwrap_or(300),
    )
    .await?)
}

#[tauri::command]
pub async fn lookup_ip_info(
    state: State<'_, AppState>,
    ip: String,
    force_refresh: Option<bool>,
) -> Result<IpLookupRecord, CommandError> {
    state.guard(None)?;
    let cfg = state.config.read().await.clone();
    if !force_refresh.unwrap_or(false) {
        if let Some(cached) = state.storage.get_cached_ip_lookup(&ip).await? {
            return Ok(cached);
        }
    }
    let rec = perform_ip_lookup(
        &ip,
        &cfg.network.ip_lookup_mode,
        cfg.network.ip_lookup_cache_hours,
    )
    .await?;
    let _ = state.storage.upsert_ip_lookup(&rec).await;
    let _ = state
        .storage
        .update_firewall_event_enrichment_for_ip(&rec)
        .await;
    Ok(rec)
}

#[tauri::command]
pub async fn export_firewall_logs(
    state: State<'_, AppState>,
    query: String,
    hours: Option<u32>,
    format: String,
    target_path: String,
) -> Result<String, CommandError> {
    state.guard(Some(FeatureId::FirewallMonitor))?;
    let _ = validate_firewall_logql(&query)?;
    let validated_path = validate_export_path(&PathBuf::from(target_path))?;
    let end_dt = Utc::now();
    let start_dt = end_dt - Duration::hours(i64::from(hours.unwrap_or(24).clamp(1, 720)));
    let result = query_firewall_explorer(&state.storage, &query, start_dt, end_dt, 2000).await?;
    if let Some(err) = result.query_error {
        return Err(SkopraError::Validation(err).into());
    }

    let fmt = format.trim().to_ascii_lowercase();
    let payload = match fmt.as_str() {
        "json" => serde_json::to_string_pretty(&result.events)
            .map_err(|e| SkopraError::Storage(e.to_string()))?,
        "log" | "raw" | "txt" => result
            .events
            .iter()
            .map(|e| {
                if !e.raw_line.is_empty() {
                    e.raw_line.clone()
                } else {
                    format!("{} [{}] {}", e.timestamp.to_rfc3339(), e.action.as_str(), e.raw_summary)
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "csv" => {
            let safe_csv = |s: &str| -> String {
                let prefixed = if s.starts_with('=') || s.starts_with('+') || s.starts_with('-') || s.starts_with('@') {
                    format!("'{s}")
                } else {
                    s.to_string()
                };
                format!("\"{}\"", prefixed.replace('"', "\"\""))
            };
            let mut out = String::from(
                "timestamp,action,source_ip,source_port,dest_ip,dest_port,protocol,interface_in,country,asn,org,tcp_flags,repeat_count,summary\n",
            );
            for ev in &result.events {
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    ev.timestamp.to_rfc3339(),
                    ev.action.as_str(),
                    safe_csv(&ev.source_ip),
                    ev.source_port.map(|p| p.to_string()).unwrap_or_default(),
                    safe_csv(&ev.dest_ip),
                    ev.dest_port.map(|p| p.to_string()).unwrap_or_default(),
                    safe_csv(&ev.protocol),
                    safe_csv(ev.interface_in.as_deref().unwrap_or("")),
                    safe_csv(ev.src_country_code.as_deref().unwrap_or("")),
                    safe_csv(ev.src_asn.as_deref().unwrap_or("")),
                    safe_csv(ev.src_org.as_deref().unwrap_or("")),
                    safe_csv(ev.tcp_flags.as_deref().unwrap_or("")),
                    ev.repeat_count,
                    safe_csv(&ev.raw_summary),
                ));
            }
            out
        }
        other => {
            return Err(
                SkopraError::Validation(format!("Unsupported export format `{other}`")).into(),
            );
        }
    };

    if let Some(parent) = validated_path.parent() {
        std::fs::create_dir_all(parent).map_err(SkopraError::from)?;
    }
    std::fs::write(&validated_path, payload).map_err(SkopraError::from)?;
    set_private_file_perms(&validated_path);
    Ok(validated_path.display().to_string())
}

// ---------- DNS ----------

#[tauri::command]
pub async fn run_dns_diagnostics(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DnsDiagnosticReport, CommandError> {
    state.guard(Some(FeatureId::DnsDiagnostics))?;
    let cfg = state.config.read().await.clone();
    let vpn_active = state
        .latest_network
        .read()
        .await
        .as_ref()
        .map(|n| n.vpn_connections.iter().any(|v| v.state.eq_ignore_ascii_case("connected")))
        .unwrap_or(false);
    let mut diag = DnsDiagnostics::new();
    let report = diag
        .run_diagnostics(
            &cfg.dns.test_domains,
            &cfg.dns.reference_resolvers,
            cfg.dns.timeout_ms,
            vpn_active,
        )
        .await;
    state.storage.insert_dns_report(&report).await?;
    *state.latest_dns.write().await = Some(report.clone());
    let _ = app.emit("telemetry://dns", &report);
    Ok(report)
}

#[tauri::command]
pub async fn get_dns_history(
    state: State<'_, AppState>,
    hours: u32,
) -> Result<Vec<DnsDiagnosticReport>, CommandError> {
    state.guard(Some(FeatureId::DnsDiagnostics))?;
    Ok(state.storage.query_dns_history(hours).await?)
}

// ---------- Network & Phase 13 OpenVPN3 Session Manager ----------

#[tauri::command]
pub async fn get_network_snapshot(
    state: State<'_, AppState>,
) -> Result<NetworkSnapshot, CommandError> {
    state.guard(None)?;
    state
        .latest_network
        .read()
        .await
        .clone()
        .ok_or_else(|| SkopraError::NotFound("network snapshot not collected yet".into()).into())
}

#[tauri::command]
pub async fn get_network_events(
    state: State<'_, AppState>,
    hours: u32,
) -> Result<Vec<NetworkEvent>, CommandError> {
    state.guard(None)?;
    Ok(state.storage.query_network_events(hours).await?)
}

#[tauri::command]
pub async fn list_openvpn3_profiles_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<OpenVpn3ProfileInfo>, CommandError> {
    state.guard(None)?;
    Ok(list_openvpn3_profiles().await?)
}

#[tauri::command]
pub async fn import_openvpn3_profile_cmd(
    state: State<'_, AppState>,
    name: String,
    ovpn_content: String,
    overwrite: bool,
    confirmed: bool,
) -> Result<OpenVpn3ProfileInfo, CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required before importing an OpenVPN3 profile.",
    )?;
    let profile = import_openvpn3_profile(&name, &ovpn_content, overwrite).await?;
    state.refresh_notify.notify_waiters();
    Ok(profile)
}

#[tauri::command]
pub async fn remove_openvpn3_profile_cmd(
    state: State<'_, AppState>,
    name: String,
    confirmed: bool,
) -> Result<(), CommandError> {
    state.guard(None)?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required before removing an OpenVPN3 profile.",
    )?;
    remove_openvpn3_profile(&name).await?;
    state.refresh_notify.notify_waiters();
    Ok(())
}

#[tauri::command]
pub async fn get_vpn_sessions(state: State<'_, AppState>) -> Result<Vec<VpnSessionInfo>, CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    let ifaces = state
        .latest_network
        .read()
        .await
        .as_ref()
        .map(|n| n.interfaces.clone())
        .unwrap_or_default();
    if let Ok(profiles) = list_openvpn3_profiles().await {
        return Ok(state.vpn_manager.sync_external_state(&profiles, &ifaces).await);
    }
    Ok(state.vpn_manager.list_sessions())
}

#[tauri::command]
pub async fn get_vpn_events(
    state: State<'_, AppState>,
    hours: Option<u32>,
) -> Result<Vec<VpnEventRecord>, CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    Ok(state.storage.query_vpn_events(hours.unwrap_or(24 * 7), 100).await?)
}

#[tauri::command]
pub async fn connect_openvpn3_profile_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    open_browser: bool,
    confirmed: bool,
) -> Result<OpenVpn3AuthPrompt, CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required before initiating an OpenVPN3 connection.",
    )?;

    let cfg = state.config.read().await.clone();
    let app_auth = app.clone();
    let app_audit = app.clone();
    let refresh_notify = state.refresh_notify.clone();
    let storage = state.storage.clone();
    let notifier = state.notifier.clone();
    let auth_mgr = state.auth_manager.clone();
    let feat_mgr = state.feature_manager.clone();
    let notif_cfg = cfg.notifications.clone();
    let cooldown = cfg.thresholds.alert_cooldown_secs;
    let alert_engine = state.alert_engine.clone();

    let info = state
        .vpn_manager
        .connect_profile(
            &name,
            cfg.vpn.connect_timeout_secs,
            Some(state.telemetry_tx.clone()),
            move |ev| {
                if ev.auth_kind == "oauth_url" {
                    if let Some(ref url) = ev.auth_url {
                        if open_browser {
                            let _ = open_https_url_in_browser(url);
                        }
                    }
                    // Send notification-bar popup without OAuth URL in body
                    let n_clone = notifier.clone();
                    let cfg_c = notif_cfg.clone();
                    let f_c = feat_mgr.clone();
                    let prof = ev.config_name.clone();
                    let app_t = app_auth.clone();
                    let locked = !auth_mgr.is_unlocked();
                    tauri::async_runtime::spawn(async move {
                        let toast = n_clone
                            .send(
                                NotificationRequest {
                                    category: NotificationCategory::Vpn,
                                    severity: AlertSeverity::Warning,
                                    title: "VPN login required".into(),
                                    body: format!("{prof} is waiting for browser sign-in"),
                                    target: Some("/network".into()),
                                    fingerprint: format!("vpn:oauth:{prof}"),
                                    resolved: false,
                                    actions: vec![
                                        ("open-browser".into(), "Open browser".into()),
                                        ("dismiss".into(), "Dismiss".into()),
                                    ],
                                    force_bypass_filter: false,
                                },
                                &cfg_c,
                                Some(&f_c),
                                locked,
                            )
                            .await;
                        if let Some(t) = toast {
                            let _ = app_t.emit("telemetry://toast", &t);
                        }
                    });
                }
                let _ = app_auth.emit("telemetry://vpn-auth", &ev);
                if matches!(ev.auth_kind.as_str(), "connected" | "disconnected" | "failed") {
                    refresh_notify.notify_waiters();
                }
            },
            move |prof, action, outcome, detail| {
                let st = storage.clone();
                let eng = alert_engine.clone();
                let app_a = app_audit.clone();
                let notif_a = state_notifier_clone(&app_a);
                let cfg_a = app_a.state::<AppState>().config.clone();
                let auth_a = app_a.state::<AppState>().auth_manager.clone();
                let feat_a = app_a.state::<AppState>().feature_manager.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = st
                        .insert_vpn_event(&prof, &action, &outcome, detail.as_deref())
                        .await;
                    let (changed, notify) = {
                        let mut lock = eng.lock().await;
                        lock.evaluate_vpn_outcome(&prof, &outcome, detail.as_deref(), cooldown)
                    };
                    let ncfg = cfg_a.read().await.notifications.clone();
                    for a in changed {
                        let _ = st.upsert_alert(&a).await;
                        let _ = app_a.emit("telemetry://alert", &a);
                    }
                    let locked = !auth_a.is_unlocked();
                    for a in notify {
                        if let Some(toast) = notif_a.notify_alert(&a, &ncfg, Some(&feat_a), locked).await {
                            let _ = app_a.emit("telemetry://toast", &toast);
                        }
                    }
                });
            },
        )
        .await?;

    rebuild_tray_menu(&app);

    Ok(OpenVpn3AuthPrompt {
        session_path: info.session_path.unwrap_or_default(),
        config_name: info.profile,
        auth_kind: info.state.as_str().to_string(),
        auth_url: None,
        message: info.message,
        timestamp: Utc::now(),
    })
}

fn state_notifier_clone(app: &AppHandle) -> std::sync::Arc<skopra_alerts::Notifier> {
    app.state::<AppState>().notifier.clone()
}

#[tauri::command]
pub async fn disconnect_openvpn3_profile_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    confirmed: bool,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    require_confirmed(
        confirmed,
        "Explicit user confirmation is required before disconnecting an OpenVPN3 session.",
    )?;
    let res = state
        .vpn_manager
        .disconnect_profile(&name, Some(&state.telemetry_tx))
        .await;
    match &res {
        Ok(()) => {
            let _ = state
                .storage
                .insert_vpn_event(&name, "disconnect", "ok", None)
                .await;
        }
        Err(err) => {
            let detail = err.to_string();
            let _ = state
                .storage
                .insert_vpn_event(&name, "disconnect", "error", Some(&detail))
                .await;
        }
    }
    rebuild_tray_menu(&app);
    state.refresh_notify.notify_waiters();
    Ok(res?)
}

#[tauri::command]
pub async fn cancel_vpn_connect_cmd(
    state: State<'_, AppState>,
    name: String,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    state.vpn_manager.cancel_connect(&name).await?;
    Ok(())
}

#[tauri::command]
pub async fn get_vpn_oauth_url_cmd(
    state: State<'_, AppState>,
    name: String,
) -> Result<Option<String>, CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    Ok(state.vpn_manager.get_oauth_url(&name))
}

#[tauri::command]
pub async fn open_vpn_oauth_url_cmd(
    state: State<'_, AppState>,
    url: String,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::VpnManager))?;
    let valid = validate_https_url(&url)?;
    open_https_url_in_browser(&valid)?;
    Ok(())
}

// ---------- Journal Logs (System & User Session) ----------

#[tauri::command]
pub async fn query_journal_logs(
    state: State<'_, AppState>,
    min_priority: Option<u8>,
    unit: Option<String>,
    category: Option<String>,
    search: Option<String>,
    since_minutes: Option<u32>,
    limit: Option<usize>,
    scope: Option<String>,
    uid_filter: Option<u32>,
) -> Result<Vec<JournalEntry>, CommandError> {
    state.guard(Some(FeatureId::JournalViewer))?;
    if let Some(ref u) = unit {
        if !u.trim().is_empty() {
            validate_systemd_unit(u)?;
        }
    }
    Ok(JournalCollector::query_entries(
        min_priority,
        unit.as_deref(),
        category.as_deref(),
        search.as_deref(),
        since_minutes,
        limit.unwrap_or(300),
        scope.as_deref(),
        uid_filter,
    )
    .await?)
}

#[tauri::command]
pub async fn export_journal_logs(
    state: State<'_, AppState>,
    format: String,
    dest_path: String,
    min_priority: Option<u8>,
    unit: Option<String>,
    category: Option<String>,
    search: Option<String>,
    since_minutes: Option<u32>,
    scope: Option<String>,
    uid_filter: Option<u32>,
) -> Result<String, CommandError> {
    state.guard(Some(FeatureId::JournalViewer))?;
    let entries = JournalCollector::query_entries(
        min_priority,
        unit.as_deref(),
        category.as_deref(),
        search.as_deref(),
        since_minutes,
        1000,
        scope.as_deref(),
        uid_filter,
    )
    .await?;
    let path = JournalCollector::export_entries(&entries, &format, &PathBuf::from(dest_path))?;
    Ok(path.display().to_string())
}

#[tauri::command]
pub async fn get_journal_retention_info(
    state: State<'_, AppState>,
) -> Result<JournalRetentionInfo, CommandError> {
    state.guard(Some(FeatureId::JournalViewer))?;
    Ok(JournalCollector::inspect_journal_retention().await)
}

// ---------- Phase 15 Service Monitoring ----------

#[tauri::command]
pub async fn get_service_list(state: State<'_, AppState>) -> Result<Vec<String>, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    Ok(state.config.read().await.service_targets.clone())
}

#[tauri::command]
pub async fn discover_services(
    state: State<'_, AppState>,
) -> Result<Vec<ServiceUnitCandidate>, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    let watched = state.config.read().await.service_targets.clone();
    Ok(discover_systemd_services(&watched).await)
}

#[tauri::command]
pub async fn save_service_target(
    state: State<'_, AppState>,
    unit: String,
) -> Result<Vec<String>, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    let valid = validate_systemd_unit(&unit)?;
    let normalized = if valid.contains('.') {
        valid
    } else {
        format!("{valid}.service")
    };
    let mut cfg = state.config.write().await;
    if !cfg.service_targets.contains(&normalized) {
        cfg.service_targets.push(normalized);
    }
    state.config_manager.save(&cfg)?;
    state.refresh_notify.notify_waiters();
    Ok(cfg.service_targets.clone())
}

#[tauri::command]
pub async fn delete_service_target(
    state: State<'_, AppState>,
    unit: String,
) -> Result<Vec<String>, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    let valid = validate_systemd_unit(&unit)?;
    let mut cfg = state.config.write().await;
    cfg.service_targets.retain(|u| u != &valid);
    state.config_manager.save(&cfg)?;
    Ok(cfg.service_targets.clone())
}

#[tauri::command]
pub async fn get_service_snapshots(
    state: State<'_, AppState>,
) -> Result<Vec<ServiceSnapshot>, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    Ok(state.latest_services.read().await.clone())
}

#[tauri::command]
pub async fn get_service_detail(
    state: State<'_, AppState>,
    unit: String,
    hours: Option<u32>,
) -> Result<ServiceDetail, CommandError> {
    state.guard(Some(FeatureId::ServiceMonitoring))?;
    let valid = validate_systemd_unit(&unit)?;
    let history = state
        .storage
        .query_service_history(&valid, hours.unwrap_or(6))
        .await?;
    let snapshot = state
        .latest_services
        .read()
        .await
        .iter()
        .find(|s| s.unit == valid)
        .cloned()
        .or_else(|| history.last().cloned())
        .unwrap_or(ServiceSnapshot {
            timestamp: Utc::now(),
            unit: valid.clone(),
            active_state: "unknown".into(),
            sub_state: "unknown".into(),
            cgroup_accounting: false,
            cpu_percent: None,
            memory_bytes: None,
            tasks: None,
            io_read_bps: None,
            io_write_bps: None,
            restarts: 0,
            active_enter_timestamp_usec: None,
            uptime_secs: None,
        });
    let journal_lines = JournalCollector::query_entries(
        None,
        Some(&valid),
        None,
        None,
        Some(hours.unwrap_or(6) * 60),
        120,
        None,
        None,
    )
    .await
    .unwrap_or_default();
    Ok(ServiceDetail {
        snapshot,
        history,
        journal_lines,
    })
}

// ---------- Phase 15 Dashboards & Query Metrics ----------

#[tauri::command]
pub async fn get_metric_catalog(
    state: State<'_, AppState>,
) -> Result<Vec<MetricCatalogEntry>, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    let cfg = state.config.read().await.clone();
    let host = state
        .latest_system
        .read()
        .await
        .as_ref()
        .map(|s| s.host.hostname.clone())
        .unwrap_or_else(|| "localhost".into());
    let ifaces = state
        .latest_network
        .read()
        .await
        .as_ref()
        .map(|n| n.interfaces.iter().map(|i| i.name.clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    let vpn_profiles = state
        .vpn_manager
        .list_sessions()
        .into_iter()
        .map(|v| v.profile)
        .collect::<Vec<_>>();
    let containers = state
        .latest_docker
        .read()
        .await
        .iter()
        .map(|c| c.name.clone())
        .collect::<Vec<_>>();
    Ok(build_metric_catalog(
        &state.feature_manager,
        &host,
        &cfg.service_targets,
        &ifaces,
        &vpn_profiles,
        &containers,
    ))
}

#[tauri::command]
pub async fn query_metrics(
    state: State<'_, AppState>,
    req: MetricQueryRequest,
) -> Result<Vec<MetricSeriesResult>, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    Ok(HistoricalMetricsEngine::query_metrics(&state.storage, &req).await?)
}

#[tauri::command]
pub async fn list_dashboards(state: State<'_, AppState>) -> Result<Vec<DashboardDef>, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    let include_docker = state.feature_manager.is_enabled(FeatureId::DockerLogs);
    Ok(DashboardStore::list(&state.storage, include_docker).await?)
}

#[tauri::command]
pub async fn get_dashboard(
    state: State<'_, AppState>,
    id: String,
) -> Result<DashboardDef, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    if id == "docker" && !state.feature_manager.is_enabled(FeatureId::DockerLogs) {
        return Err(SkopraError::FeatureDisabled {
            feature: FeatureId::DockerLogs.as_str().to_string(),
        }
        .into());
    }
    Ok(DashboardStore::get(&state.storage, &id).await?)
}

#[tauri::command]
pub async fn save_dashboard(
    state: State<'_, AppState>,
    dashboard: DashboardDef,
) -> Result<DashboardDef, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    Ok(DashboardStore::save(&state.storage, dashboard).await?)
}

#[tauri::command]
pub async fn duplicate_dashboard(
    state: State<'_, AppState>,
    source_id: String,
    new_title: String,
) -> Result<DashboardDef, CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    Ok(DashboardStore::duplicate(&state.storage, &source_id, &new_title).await?)
}

#[tauri::command]
pub async fn delete_dashboard(
    state: State<'_, AppState>,
    id: String,
    confirmed: bool,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::Dashboards))?;
    require_confirmed(confirmed, "Confirm deleting this dashboard.")?;
    Ok(DashboardStore::delete(&state.storage, &id).await?)
}

// ---------- Phase 18 Docker Logs & Containers ----------

#[tauri::command]
pub async fn get_docker_status(state: State<'_, AppState>) -> Result<DockerStatusDto, CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    let sock = state.config.read().await.docker.socket_path.clone();
    let client = DockerClient::new(&sock)?;
    Ok(client.probe_status().await)
}

#[tauri::command]
pub async fn list_docker_containers(
    state: State<'_, AppState>,
) -> Result<Vec<DockerContainerInfo>, CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    let cached = state.latest_docker.read().await.clone();
    if !cached.is_empty() {
        return Ok(cached);
    }
    let sock = state.config.read().await.docker.socket_path.clone();
    let client = DockerClient::new(&sock)?;
    Ok(client.list_containers().await?)
}

#[tauri::command]
pub async fn get_docker_container_detail(
    state: State<'_, AppState>,
    id: String,
) -> Result<DockerContainerDetail, CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    let sock = state.config.read().await.docker.socket_path.clone();
    let client = DockerClient::new(&sock)?;
    Ok(client.inspect_container(&id).await?)
}

#[tauri::command]
pub async fn start_docker_log_stream(
    state: State<'_, AppState>,
    id: String,
    tail: Option<u32>,
    since: Option<String>,
    regex_filter: Option<String>,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    let cfg = state.config.read().await.docker.clone();
    state
        .docker_streams
        .start_stream(
            &cfg.socket_path,
            &id,
            tail.unwrap_or(200),
            since,
            regex_filter,
            cfg.redact_secrets,
            state.telemetry_tx.clone(),
        )
        .await?;
    Ok(())
}

#[tauri::command]
pub async fn stop_docker_log_stream(
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    state.docker_streams.stop_stream(&id);
    Ok(())
}

#[tauri::command]
pub async fn set_docker_log_paused(
    state: State<'_, AppState>,
    id: String,
    paused: bool,
) -> Result<(), CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    state.docker_streams.set_stream_paused(&id, paused);
    Ok(())
}

#[tauri::command]
pub async fn export_docker_logs(
    state: State<'_, AppState>,
    lines: Vec<DockerLogLine>,
    format: DockerExportFormat,
    dest_path: String,
    include_secrets: bool,
    confirmed: bool,
) -> Result<String, CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    require_confirmed(
        confirmed,
        "Explicit confirmation is required before exporting container logs to disk.",
    )?;
    let validated_path = validate_export_path(&PathBuf::from(dest_path))?;
    let cfg_redact = state.config.read().await.docker.redact_secrets;
    let should_mask = cfg_redact && !include_secrets;

    let sanitized: Vec<DockerLogLine> = lines
        .into_iter()
        .map(|mut l| {
            if should_mask {
                l.text = mask_secrets(&l.text).into_owned();
            }
            l
        })
        .collect();

    let payload = match format {
        DockerExportFormat::Json => serde_json::to_string_pretty(&sanitized)
            .map_err(|e| SkopraError::Storage(e.to_string()))?,
        DockerExportFormat::Csv => {
            let mut out = String::from("timestamp,stream,level,text\n");
            for l in &sanitized {
                let ts = l.timestamp.as_deref().unwrap_or("");
                let escaped_text = l.text.replace('"', "\"\"");
                out.push_str(&format!(
                    "\"{}\",\"{}\",\"{}\",\"{}\"\n",
                    ts, l.stream, l.level, escaped_text
                ));
            }
            out
        }
        DockerExportFormat::Txt => {
            let mut out = String::new();
            for l in &sanitized {
                let ts = l.timestamp.as_deref().unwrap_or("-");
                out.push_str(&format!("{} [{}] [{}] {}\n", ts, l.stream, l.level, l.text));
            }
            out
        }
    };

    if let Some(parent) = validated_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            SkopraError::from_path_io(
                &parent.display().to_string(),
                e,
                "Choose a writable export folder.",
            )
        })?;
    }
    std::fs::write(&validated_path, payload).map_err(|e| {
        SkopraError::from_path_io(
            &validated_path.display().to_string(),
            e,
            "Choose a writable export file path.",
        )
    })?;
    set_private_file_perms(&validated_path);
    Ok(validated_path.display().to_string())
}

#[tauri::command]
pub async fn get_docker_events(
    state: State<'_, AppState>,
    hours: Option<u32>,
) -> Result<Vec<DockerEventRecord>, CommandError> {
    state.guard(Some(FeatureId::DockerLogs))?;
    Ok(state
        .storage
        .query_docker_events(hours.unwrap_or(24), 200)
        .await?)
}

// ---------- Author, Registered License & Security Scanner ----------

#[tauri::command]
pub async fn get_author_license(
    state: State<'_, AppState>,
) -> Result<AuthorLicenseInfo, CommandError> {
    state.guard(None)?;
    let cfg = state.config.read().await;
    Ok(AuthorLicenseInfo {
        author_name: cfg.author.name.clone(),
        email: cfg.author.email.clone(),
        github_url: cfg.author.github_url.clone(),
        linkedin_url: cfg.author.linkedin_url.clone(),
        website_url: cfg.author.website_url.clone(),
        other_profiles: cfg.author.other_profiles.clone(),
        repository_url: "https://github.com/nithiyarasanb/skopra".to_string(),
        license_id: "Apache-2.0".to_string(),
        license_name: "Apache License, Version 2.0".to_string(),
        copyright_notice: "Copyright 2026 Nithiyarasan".to_string(),
        tagline: "See everything. Miss nothing.".to_string(),
    })
}

#[tauri::command]
pub async fn get_security_overview(
    state: State<'_, AppState>,
) -> Result<SecurityOverviewDto, CommandError> {
    state.guard(Some(FeatureId::SecurityScanner))?;
    let cfg = state.config.read().await.clone();
    let clam = probe_clamav_status_async().await;
    let mut ov = state
        .storage
        .query_security_overview(
            clam,
            cfg.security_scanner.enabled,
            cfg.security_scanner.schedule_mode.clone(),
            None,
        )
        .await?;
    ov.next_run_at = compute_next_scan_at(&cfg.security_scanner, &ov.recent_runs);
    Ok(ov)
}

#[tauri::command]
pub async fn run_security_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: Option<String>,
) -> Result<ScanRunRecord, CommandError> {
    state.guard(Some(FeatureId::SecurityScanner))?;
    let clean_mode = match mode.as_deref().map(str::trim) {
        Some("av_only") => "av_only",
        Some("cve_only") => "cve_only",
        _ => "full",
    };
    Ok(execute_security_scan_job(&app, "manual", clean_mode).await?)
}

#[tauri::command]
pub async fn cancel_security_scan(state: State<'_, AppState>) -> Result<bool, CommandError> {
    state.guard(Some(FeatureId::SecurityScanner))?;
    let guard = state.active_scan_cancel.lock().await;
    if let Some(ref tok) = *guard {
        tok.cancel();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
pub async fn quarantine_av_finding(
    state: State<'_, AppState>,
    finding_id: String,
    confirmed: bool,
) -> Result<AvFinding, CommandError> {
    state.guard(Some(FeatureId::SecurityScanner))?;
    require_confirmed(
        confirmed,
        "Confirm quarantining the flagged file into Skopra's protected 0700 vault.",
    )?;
    let mut finding = state
        .storage
        .get_av_finding(&finding_id)
        .await?
        .ok_or_else(|| SkopraError::NotFound(format!("AV finding `{finding_id}` not found")))?;
    if finding.quarantined {
        return Ok(finding);
    }
    let q_dir = state.config_manager.data_dir().join("quarantine");
    let q_path = quarantine_threat_file(&finding.file_path, &q_dir)?;
    let q_str = q_path.display().to_string();
    state
        .storage
        .mark_av_finding_quarantined(&finding.id, &q_str)
        .await?;
    finding.quarantined = true;
    finding.quarantine_path = Some(q_str);
    Ok(finding)
}

fn validate_apt_package_name(pkg: &str) -> Result<String, SkopraError> {
    let clean = pkg.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('-')
        || !clean
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-' | ':'))
    {
        return Err(SkopraError::Validation(format!(
            "Invalid package identifier `{pkg}`"
        )));
    }
    Ok(clean.to_string())
}

#[tauri::command]
pub async fn apply_cve_fix(
    app: AppHandle,
    state: State<'_, AppState>,
    package_name: String,
    confirmed: bool,
) -> Result<String, CommandError> {
    state.guard(Some(FeatureId::SecurityScanner))?;
    require_confirmed(
        confirmed,
        "Confirm upgrading the package via pkexec apt-get (--only-upgrade).",
    )?;
    let pkg = validate_apt_package_name(&package_name)?;

    let out = tokio::process::Command::new("pkexec")
        .args([
            "apt-get",
            "install",
            "-y",
            "--only-upgrade",
            "--no-install-recommends",
            &pkg,
        ])
        .output()
        .await
        .map_err(|e| SkopraError::Collector {
            collector: "cve-fix".into(),
            message: format!(
                "Failed launching pkexec apt-get: {e}. Run manually: sudo apt-get install --only-upgrade -y {pkg}"
            ),
        })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(SkopraError::Collector {
            collector: "cve-fix".into(),
            message: format!(
                "Package upgrade exited without applying ({}). Manual command: sudo apt-get install --only-upgrade -y {}",
                if stderr.is_empty() { "cancelled or denied" } else { &stderr },
                pkg
            ),
        }
        .into());
    }

    // Trigger follow-up CVE-only audit cleanly in background so Security UI refreshes automatically
    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = execute_security_scan_job(&app_clone, "post-fix", "cve_only").await;
    });

    let stdout = String::from_utf8_lossy(&out.stdout);
    let summary = stdout
        .lines()
        .last()
        .map(|l| format!("Upgraded {pkg}: {l}"))
        .unwrap_or_else(|| format!("Package `{pkg}` upgraded successfully."));
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skopra_core::AuthManager;
    use std::collections::{BTreeMap, HashSet};

    #[test]
    fn command_guard_registry() {
        let mut seen = HashSet::new();
        for spec in COMMAND_GUARDS {
            assert!(
                seen.insert(spec.name),
                "duplicate command guard entry '{}'",
                spec.name
            );
            if !spec.requires_session {
                assert!(
                    matches!(
                        spec.name,
                        "get_auth_status" | "set_initial_password" | "login"
                    ),
                    "only the three auth bootstrap commands may omit requires_session: '{}'",
                    spec.name
                );
            }
        }

        // Verify source files ensure every #[tauri::command] handler is registered in COMMAND_GUARDS
        let src = include_str!("commands.rs");
        let lib_src = include_str!("lib.rs");
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pub async fn ") {
                if let Some((fn_name, _)) = rest.split_once('(') {
                    assert!(
                        seen.contains(fn_name),
                        "command handler '{fn_name}' missing from COMMAND_GUARDS"
                    );
                    assert!(
                        lib_src.contains(&format!("commands::{fn_name}")),
                        "command handler '{fn_name}' not wired in tauri::generate_handler!"
                    );
                }
            }
        }

        // Runtime enforcement check: AuthManager locks & FeatureManager disables cleanly
        let tmp = std::env::temp_dir().join(format!("skopra_guard_test_{}.toml", std::process::id()));
        let auth = AuthManager::new(tmp, true, 10);
        assert!(matches!(auth.require_session(), Err(SkopraError::Locked)));

        let feats = skopra_core::FeatureManager::new(&BTreeMap::new());
        assert!(feats.is_enabled(FeatureId::ServiceMonitoring));
        assert!(feats.is_enabled(FeatureId::SecurityScanner));
        for spec in COMMAND_GUARDS {
            if let Some(fid) = spec.feature {
                if matches!(
                    fid,
                    FeatureId::VpnManager | FeatureId::Dashboards | FeatureId::DockerLogs
                ) {
                    assert!(matches!(
                        feats.require_feature(fid),
                        Err(SkopraError::FeatureDisabled { .. })
                    ));
                }
            }
        }
    }
}
