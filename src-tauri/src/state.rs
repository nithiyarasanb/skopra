use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tokio_util::sync::CancellationToken;

use skopra_alerts::{AlertEngine, Notifier};
use skopra_collectors::networking::vpn_session::VpnSessionManager;
use skopra_collectors::services::docker::DockerLogStreamManager;
use skopra_core::{
    AuthManager, ConfigManager, DnsDiagnosticReport, DockerContainerInfo, FeatureId,
    FeatureManager, FirewallStatus, NetworkSnapshot, ScanProgressPayload, ServiceSnapshot,
    SkopraConfig, SkopraResult, SystemSnapshotBundle, TelemetryEvent,
};
use skopra_storage::SkopraStorage;

use crate::supervisor::CollectorSupervisor;

pub struct AppState {
    pub config_manager: ConfigManager,
    pub config: Arc<RwLock<SkopraConfig>>,
    pub storage: SkopraStorage,
    pub alert_engine: Arc<Mutex<AlertEngine>>,
    pub auth_manager: Arc<AuthManager>,
    pub feature_manager: Arc<FeatureManager>,
    pub vpn_manager: Arc<VpnSessionManager>,
    pub docker_streams: Arc<DockerLogStreamManager>,
    pub notifier: Arc<Notifier>,
    pub supervisor: Arc<CollectorSupervisor>,
    pub telemetry_tx: mpsc::Sender<TelemetryEvent>,
    pub latest_system: Arc<RwLock<Option<SystemSnapshotBundle>>>,
    pub latest_network: Arc<RwLock<Option<NetworkSnapshot>>>,
    pub latest_dns: Arc<RwLock<Option<DnsDiagnosticReport>>>,
    pub latest_firewall_status: Arc<RwLock<Option<FirewallStatus>>>,
    pub latest_services: Arc<RwLock<Vec<ServiceSnapshot>>>,
    pub latest_docker: Arc<RwLock<Vec<DockerContainerInfo>>>,
    pub active_scan_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub latest_scan_progress: Arc<RwLock<Option<ScanProgressPayload>>>,
    pub paused: Arc<AtomicBool>,
    pub sleeping: Arc<AtomicBool>,
    pub shutdown: Arc<AtomicBool>,
    pub refresh_notify: Arc<Notify>,
}

impl AppState {
    /// Unified single-path IPC guard: verifies unlocked auth session and optional feature flag.
    pub fn guard(&self, feature: Option<FeatureId>) -> SkopraResult<()> {
        self.auth_manager.require_session()?;
        if let Some(fid) = feature {
            self.feature_manager.require_feature(fid)?;
        }
        Ok(())
    }
}
