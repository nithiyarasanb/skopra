mod autostart;
mod commands;
mod state;
mod supervisor;
mod tray;

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use skopra_alerts::{
    run_dbus_action_listener, AlertEngine, DbusNotificationBackend, Notifier,
};
use skopra_collectors::cpu_mem::CpuMemCollector;
use skopra_collectors::disk::DiskCollector;
use skopra_collectors::networking::network::NetworkCollector;
use skopra_collectors::networking::vpn::open_https_url_in_browser;
use skopra_collectors::networking::vpn_session::{RealOpenVpn3Backend, VpnSessionManager};
use skopra_collectors::services::docker::DockerLogStreamManager;
use skopra_collectors::system::{collect_host_info, watch_sleep_resume};
use skopra_core::{
    AlertRecord, AuthManager, ConfigManager, FeatureManager, NotificationConfig,
    SystemSnapshotBundle, TelemetryEvent, UiNavigatePayload,
};
use skopra_storage::{RetentionManager, SkopraStorage};

use crate::state::AppState;
use crate::supervisor::CollectorSupervisor;
use crate::tray::{
    compute_unacked_critical, rebuild_tray_menu, setup_system_tray, show_main_window,
    update_tray_critical_badge,
};

pub fn run() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .setup(move |app| {
            let app_handle = app.handle().clone();

            let runtime_init = tauri::async_runtime::block_on(async {
                let config_manager = ConfigManager::from_xdg()?;
                let mut config = config_manager.load_or_create()?;
                let storage = SkopraStorage::connect(&config_manager.db_path()).await?;
                match storage.recover_stale_running_scans().await {
                    Ok(recovered) if recovered > 0 => {
                        warn!(recovered, "marked interrupted security scan runs from previous session");
                    }
                    Err(err) => {
                        warn!(%err, "failed recovering stale running security scans");
                    }
                    _ => {}
                }
                let existing_alerts = storage.list_alerts(None).await.unwrap_or_default();
                let alert_engine = Arc::new(Mutex::new(AlertEngine::new(existing_alerts)));
                let auth_manager = Arc::new(AuthManager::new(
                    config_manager.auth_path(),
                    config.auth.required,
                    config.auth.idle_lock_minutes,
                ));
                let feature_manager = Arc::new(FeatureManager::new(&config.features));

                // Auto-seed important server services on first run when ServiceMonitoring is enabled cleanly.
                if config.service_targets.is_empty()
                    && feature_manager.is_enabled(skopra_core::FeatureId::ServiceMonitoring)
                {
                    let seeded = skopra_collectors::services::systemd::auto_seed_important_server_units().await;
                    if !seeded.is_empty() {
                        info!(count = seeded.len(), "auto-seeded important server services for monitoring");
                        config.service_targets = seeded;
                        let _ = config_manager.save(&config);
                    }
                }

                Ok::<_, skopra_core::SkopraError>((
                    config_manager,
                    config,
                    storage,
                    alert_engine,
                    auth_manager,
                    feature_manager,
                ))
            })
            .expect("failed initializing Skopra core state");

            let (config_manager, config, storage, alert_engine, auth_manager, feature_manager) =
                runtime_init;
            let (tx, rx) = mpsc::channel::<TelemetryEvent>(256);

            let notifier = Arc::new(Notifier::new(Arc::new(DbusNotificationBackend)));
            let vpn_manager = Arc::new(VpnSessionManager::new(Arc::new(RealOpenVpn3Backend)));
            let docker_streams = Arc::new(DockerLogStreamManager::new(config.docker.max_streams));
            let supervisor = Arc::new(CollectorSupervisor::new());
            let initial_features = config.features.clone();

            let state = AppState {
                config_manager,
                config: Arc::new(RwLock::new(config)),
                storage,
                alert_engine,
                auth_manager,
                feature_manager,
                vpn_manager,
                docker_streams,
                notifier,
                supervisor: Arc::clone(&supervisor),
                telemetry_tx: tx.clone(),
                latest_system: Arc::new(RwLock::new(None)),
                latest_network: Arc::new(RwLock::new(None)),
                latest_dns: Arc::new(RwLock::new(None)),
                latest_firewall_status: Arc::new(RwLock::new(None)),
                latest_services: Arc::new(RwLock::new(Vec::new())),
                latest_docker: Arc::new(RwLock::new(Vec::new())),
                active_scan_cancel: Arc::new(Mutex::new(None)),
                latest_scan_progress: Arc::new(RwLock::new(None)),
                paused: Arc::new(AtomicBool::new(false)),
                sleeping: Arc::new(AtomicBool::new(false)),
                shutdown: Arc::new(AtomicBool::new(false)),
                refresh_notify: Arc::new(Notify::new()),
            };

            app.manage(state);

            if let Err(err) = setup_system_tray(&app_handle) {
                warn!(%err, "failed to initialize system tray icon");
            }

            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            let cap_notifier = app.state::<AppState>().notifier.clone();
            tauri::async_runtime::spawn(async move {
                let _ = cap_notifier.refresh_capabilities().await;
            });

            spawn_orchestrator(app_handle.clone(), tx, rx);
            supervisor.reconcile(&app_handle, &initial_features);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if !state.shutdown.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_auth_status,
            commands::set_initial_password,
            commands::login,
            commands::logout,
            commands::lock_app,
            commands::change_password,
            commands::set_idle_lock,
            commands::set_auth_required,
            commands::get_initial_state,
            commands::refresh_all,
            commands::toggle_collection_paused,
            commands::get_metric_history,
            commands::get_firewall_events,
            commands::get_firewall_ip_summaries,
            commands::get_firewall_status,
            commands::query_firewall_logs,
            commands::lookup_ip_info,
            commands::export_firewall_logs,
            commands::run_dns_diagnostics,
            commands::get_dns_history,
            commands::get_network_snapshot,
            commands::get_network_events,
            commands::query_journal_logs,
            commands::export_journal_logs,
            commands::get_journal_retention_info,
            commands::get_alerts,
            commands::acknowledge_alert,
            commands::resolve_alert,
            commands::get_notification_status,
            commands::send_test_notification,
            commands::snooze_notifications,
            commands::mute_notifications,
            commands::get_config,
            commands::update_config,
            commands::get_storage_stats,
            commands::run_retention_cleanup,
            commands::backup_database,
            commands::restore_database,
            commands::set_autostart,
            commands::get_features,
            commands::set_feature,
            commands::delete_feature_data,
            commands::dismiss_new_features_notice,
            commands::list_openvpn3_profiles_cmd,
            commands::import_openvpn3_profile_cmd,
            commands::remove_openvpn3_profile_cmd,
            commands::get_vpn_sessions,
            commands::get_vpn_events,
            commands::connect_openvpn3_profile_cmd,
            commands::disconnect_openvpn3_profile_cmd,
            commands::cancel_vpn_connect_cmd,
            commands::get_vpn_oauth_url_cmd,
            commands::open_vpn_oauth_url_cmd,
            commands::get_service_list,
            commands::discover_services,
            commands::save_service_target,
            commands::delete_service_target,
            commands::get_service_snapshots,
            commands::get_service_detail,
            commands::get_metric_catalog,
            commands::query_metrics,
            commands::list_dashboards,
            commands::get_dashboard,
            commands::save_dashboard,
            commands::duplicate_dashboard,
            commands::delete_dashboard,
            commands::get_docker_status,
            commands::list_docker_containers,
            commands::get_docker_container_detail,
            commands::start_docker_log_stream,
            commands::stop_docker_log_stream,
            commands::set_docker_log_paused,
            commands::export_docker_logs,
            commands::get_docker_events,
            commands::get_author_license,
            commands::get_security_overview,
            commands::run_security_scan,
            commands::cancel_security_scan,
            commands::quarantine_av_finding,
            commands::apply_cve_fix,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Skopra");
}

fn spawn_orchestrator(
    app: AppHandle,
    tx: mpsc::Sender<TelemetryEvent>,
    mut rx: mpsc::Receiver<TelemetryEvent>,
) {
    // 1. Sleep / Resume D-Bus watcher (also auto-locks session on suspend)
    let sleep_tx = tx.clone();
    tauri::async_runtime::spawn(async move {
        watch_sleep_resume(sleep_tx).await;
    });

    // 2. Notification ActionInvoked listener routing popup actions cleanly
    let (action_tx, mut action_rx) = mpsc::unbounded_channel();
    let listener_notifier = app.state::<AppState>().notifier.clone();
    tauri::async_runtime::spawn(async move {
        run_dbus_action_listener(listener_notifier, action_tx).await;
    });
    let app_actions = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app_actions.state::<AppState>();
        while let Some(ev) = action_rx.recv().await {
            let unlocked = state.auth_manager.is_unlocked();
            match ev.action_key.as_str() {
                "open" => {
                    show_main_window(&app_actions);
                    if unlocked {
                        let route = ev.target.unwrap_or_else(|| "/alerts".into());
                        let _ = app_actions.emit(
                            "telemetry://navigate",
                            UiNavigatePayload { route, param: None },
                        );
                    }
                }
                "ack" if unlocked => {
                    if let Some(fp) = ev.fingerprint {
                        let alerts = state.alert_engine.lock().await.list_alerts();
                        if let Some(found) = alerts.into_iter().find(|a| a.fingerprint == fp) {
                            if let Ok(updated) = state.alert_engine.lock().await.acknowledge(&found.id) {
                                let _ = state.storage.upsert_alert(&updated).await;
                                let _ = app_actions.emit("telemetry://alert", &updated);
                                let cnt = compute_unacked_critical(&state).await;
                                update_tray_critical_badge(&app_actions, cnt);
                            }
                        }
                    }
                }
                "snooze" if unlocked => {
                    if let Some(fp) = ev.fingerprint {
                        state.notifier.snooze_fingerprint(&fp, chrono::Duration::hours(1));
                    }
                }
                "open-browser" => {
                    if unlocked {
                        let handled = if let Some(fp) = ev.fingerprint {
                            if let Some(profile) = fp.strip_prefix("vpn:oauth:") {
                                if let Some(url) = state.vpn_manager.get_oauth_url(profile) {
                                    let _ = open_https_url_in_browser(&url);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !handled {
                            show_main_window(&app_actions);
                            let _ = app_actions.emit(
                                "telemetry://navigate",
                                UiNavigatePayload {
                                    route: ev.target.unwrap_or_else(|| "/network".into()),
                                    param: None,
                                },
                            );
                        }
                    } else {
                        show_main_window(&app_actions);
                    }
                }
                _ => {}
            }
        }
    });

    // 3. Central event consumer: persistence + alert evaluation + notifications + UI emit
    let app_consumer = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app_consumer.state::<AppState>();
        let mut system_persist_counter: u64 = 0;
        let mut service_persist_counter: u64 = 0;
        let mut docker_persist_counter: u64 = 0;

        while let Some(event) = rx.recv().await {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let cfg = state.config.read().await.clone();

            match event {
                TelemetryEvent::SleepResume { sleeping } => {
                    state.sleeping.store(sleeping, Ordering::Relaxed);
                    if sleeping {
                        state.docker_streams.stop_all();
                        state.vpn_manager.clear_sensitive_urls();
                        state.auth_manager.lock();
                        let _ = app_consumer.emit("telemetry://auth", state.auth_manager.status());
                    }
                    info!(sleeping, "system sleep/resume transition");
                }
                TelemetryEvent::SystemSnapshot(bundle) => {
                    system_persist_counter = system_persist_counter.wrapping_add(1);
                    if system_persist_counter % 3 == 1 {
                        if let Err(err) = state.storage.insert_system_metric(&bundle.metrics).await {
                            error!(%err, "failed persisting system metric");
                        }
                    }

                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_system(&bundle.metrics, &bundle.disks, &cfg.thresholds)
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;

                    *state.latest_system.write().await = Some((*bundle).clone());
                    let _ = app_consumer.emit("telemetry://system", &*bundle);
                }
                TelemetryEvent::NetworkSnapshot(net) => {
                    *state.latest_network.write().await = Some((*net).clone());
                    let _ = app_consumer.emit("telemetry://network", &*net);
                }
                TelemetryEvent::NetworkEvent(net_ev) => {
                    if let Err(err) = state.storage.insert_network_event(&net_ev).await {
                        error!(%err, "failed persisting network event");
                    }
                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_network_events(
                            std::slice::from_ref(&net_ev),
                            cfg.thresholds.alert_cooldown_secs,
                        )
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                    let _ = app_consumer.emit("telemetry://network-event", &net_ev);
                }
                TelemetryEvent::DnsReport(report) => {
                    if let Err(err) = state.storage.insert_dns_report(&report).await {
                        error!(%err, "failed persisting DNS report");
                    }
                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_dns(&report, cfg.thresholds.alert_cooldown_secs)
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                    *state.latest_dns.write().await = Some((*report).clone());
                    let _ = app_consumer.emit("telemetry://dns", &*report);
                }
                TelemetryEvent::FirewallEvents(events) => {
                    if !events.is_empty() {
                        if let Err(err) = state.storage.insert_firewall_events(&events).await {
                            error!(%err, "failed persisting firewall events");
                        }
                        if let Ok(summaries) = state
                            .storage
                            .query_firewall_ip_summaries(
                                1,
                                cfg.thresholds.firewall_burst_count,
                                cfg.thresholds.firewall_burst_window_secs,
                            )
                            .await
                        {
                            let (changed, notify) = {
                                let mut engine = state.alert_engine.lock().await;
                                engine.evaluate_firewall_bursts(
                                    &summaries,
                                    cfg.thresholds.alert_cooldown_secs,
                                )
                            };
                            persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                        }
                        let _ = app_consumer.emit("telemetry://firewall", &events);
                    }
                }
                TelemetryEvent::JournalBatch(batch) => {
                    if !batch.is_empty() {
                        let (changed, notify) = {
                            let mut engine = state.alert_engine.lock().await;
                            engine.evaluate_journal_batch(
                                &batch,
                                cfg.thresholds.alert_cooldown_secs,
                            )
                        };
                        persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                        let _ = app_consumer.emit("telemetry://journal", &batch);
                    }
                }
                TelemetryEvent::AlertUpdated(alert) => {
                    let _ = state.storage.upsert_alert(&alert).await;
                    let _ = app_consumer.emit("telemetry://alert", &alert);
                }
                TelemetryEvent::VpnState(sessions) => {
                    let _ = app_consumer.emit("telemetry://vpn-state", &sessions);
                }
                TelemetryEvent::ServiceSnapshots(snaps) => {
                    service_persist_counter = service_persist_counter.wrapping_add(1);
                    if service_persist_counter % 2 == 1 {
                        let _ = state.storage.insert_service_snapshots(&snaps).await;
                    }
                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_services(&snaps, &cfg.thresholds)
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                    *state.latest_services.write().await = snaps.clone();
                    let _ = app_consumer.emit("telemetry://service", &snaps);
                }
                TelemetryEvent::ScanProgress(progress) => {
                    *state.latest_scan_progress.write().await = Some(progress.clone());
                    let _ = app_consumer.emit("telemetry://scan-progress", &progress);
                }
                TelemetryEvent::ScanCompleted(run) => {
                    let _ = app_consumer.emit("telemetry://scan-completed", &run);
                }
                TelemetryEvent::AuthState(status) => {
                    let _ = app_consumer.emit("telemetry://auth", &status);
                }
                TelemetryEvent::FeaturesChanged(list) => {
                    rebuild_tray_menu(&app_consumer);
                    let _ = app_consumer.emit("telemetry://features", &list);
                }
                TelemetryEvent::DockerContainers(containers) => {
                    docker_persist_counter = docker_persist_counter.wrapping_add(1);
                    if docker_persist_counter % 2 == 1 {
                        let _ = state.storage.insert_docker_metrics(&containers).await;
                    }
                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_docker(&containers, &[], cfg.thresholds.alert_cooldown_secs)
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                    *state.latest_docker.write().await = containers.clone();
                    let _ = app_consumer.emit("telemetry://docker-containers", &containers);
                }
                TelemetryEvent::DockerLogBatch(batch) => {
                    if state.auth_manager.is_unlocked()
                        && state
                            .feature_manager
                            .is_enabled(skopra_core::FeatureId::DockerLogs)
                    {
                        let _ = app_consumer.emit("telemetry://docker-log", &batch);
                    }
                }
                TelemetryEvent::DockerEvent(ev) => {
                    let _ = state.storage.insert_docker_event(&ev).await;
                    let containers = state.latest_docker.read().await.clone();
                    let (changed, notify) = {
                        let mut engine = state.alert_engine.lock().await;
                        engine.evaluate_docker(
                            &containers,
                            std::slice::from_ref(&ev),
                            cfg.thresholds.alert_cooldown_secs,
                        )
                    };
                    persist_and_notify_alerts(&app_consumer, &state, changed, notify, &cfg.notifications).await;
                    let _ = app_consumer.emit("telemetry://docker-event", &ev);
                }
                TelemetryEvent::Toast(toast) => {
                    let _ = app_consumer.emit("telemetry://toast", &toast);
                }
                TelemetryEvent::Navigate(nav) => {
                    let _ = app_consumer.emit("telemetry://navigate", &nav);
                }
            }
        }
    });

    // 4. Core System + CPU/Mem + Disk + Passive Network task (always enabled)
    let app_sys = app.clone();
    let tx_sys = tx;
    tauri::async_runtime::spawn(async move {
        let state = app_sys.state::<AppState>();
        let mut cpu_mem = CpuMemCollector::new();
        let mut disk = DiskCollector::new();
        let mut net = NetworkCollector::new();
        let host = collect_host_info(cpu_mem.system_ref());

        let mut cached_disks = Vec::new();
        let mut disk_read_bps = 0.0;
        let mut disk_write_bps = 0.0;
        let mut net_rx_bps = 0.0;
        let mut net_tx_bps = 0.0;
        let mut tick: u64 = 0;

        loop {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let cfg = state.config.read().await.clone();

            if !state.paused.load(Ordering::Relaxed) && !state.sleeping.load(Ordering::Relaxed) {
                let sys_secs = cfg.intervals.system_secs.max(1);
                let disk_mod = (cfg.intervals.disk_secs / sys_secs).max(1);
                let net_mod = (cfg.intervals.network_secs / sys_secs).max(1);

                if tick % disk_mod == 0 {
                    let (d, r, w) = disk.collect();
                    cached_disks = d;
                    disk_read_bps = r;
                    disk_write_bps = w;
                }

                if tick % net_mod == 0 {
                    let (net_snap, rx, tx_bps, net_events) =
                        net.collect(&cfg.network.ping_targets).await;
                    net_rx_bps = rx;
                    net_tx_bps = tx_bps;
                    let _ = tx_sys.try_send(TelemetryEvent::NetworkSnapshot(Box::new(net_snap)));
                    for ev in net_events {
                        let _ = tx_sys.try_send(TelemetryEvent::NetworkEvent(ev));
                    }
                }

                let (metrics, top_processes) = cpu_mem.collect(
                    net_rx_bps,
                    net_tx_bps,
                    disk_read_bps,
                    disk_write_bps,
                    30,
                );
                let bundle = SystemSnapshotBundle {
                    host: host.clone(),
                    metrics,
                    disks: cached_disks.clone(),
                    top_processes,
                };
                let _ = tx_sys.try_send(TelemetryEvent::SystemSnapshot(Box::new(bundle)));
                tick = tick.wrapping_add(1);
            } else if state.sleeping.load(Ordering::Relaxed) {
                disk.reset_baselines();
                net.reset_baselines();
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(cfg.intervals.system_secs.max(1))) => {}
                _ = state.refresh_notify.notified() => {}
            }
        }
    });

    // 5. Idle auto-lock ticker (checks every 5s)
    let app_idle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app_idle.state::<AppState>();
        loop {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            if state.auth_manager.check_idle_timeout() {
                state.docker_streams.stop_all();
                state.vpn_manager.clear_sensitive_urls();
                let _ = app_idle.emit("telemetry://auth", state.auth_manager.status());
            }
        }
    });

    // 6. Scheduled retention cleanup task
    let app_ret = app;
    tauri::async_runtime::spawn(async move {
        let state = app_ret.state::<AppState>();
        loop {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let cfg = state.config.read().await.clone();
            let _ = RetentionManager::run_cleanup(
                &state.storage,
                cfg.retention.retention_days,
                cfg.retention.max_db_size_mb,
            )
            .await;
            let _ = Utc::now();
            tokio::time::sleep(Duration::from_secs(cfg.intervals.retention_cleanup_secs.max(60)))
                .await;
        }
    });
}

pub(crate) async fn persist_and_notify_alerts(
    app: &AppHandle,
    state: &AppState,
    changed: Vec<AlertRecord>,
    notify: Vec<AlertRecord>,
    notif_cfg: &NotificationConfig,
) {
    let mut need_badge_update = false;
    for alert in changed {
        need_badge_update = true;
        let _ = state.storage.upsert_alert(&alert).await;
        let _ = app.emit("telemetry://alert", &alert);
        if alert.state == skopra_core::AlertState::Resolved {
            let is_locked = !state.auth_manager.is_unlocked();
            let _ = state
                .notifier
                .notify_alert(&alert, notif_cfg, Some(&state.feature_manager), is_locked)
                .await;
        }
    }
    let is_locked = !state.auth_manager.is_unlocked();
    for alert in notify {
        if let Some(toast) = state
            .notifier
            .notify_alert(&alert, notif_cfg, Some(&state.feature_manager), is_locked)
            .await
        {
            let _ = app.emit("telemetry://toast", &toast);
        }
    }
    if need_badge_update {
        let cnt = compute_unacked_critical(state).await;
        update_tray_critical_badge(app, cnt);
    }
}
