use serde::{Deserialize, Serialize};

use crate::features::FeatureStateDto;
use crate::models::{
    AlertRecord, AuthStatus, DnsDiagnosticReport, DockerContainerInfo, DockerEventRecord,
    DockerLogBatch, FirewallEvent, JournalEntry, NetworkEvent, NetworkSnapshot, ServiceSnapshot,
    SystemSnapshotBundle, UiNavigatePayload, UiToastPayload, VpnSessionInfo,
};

/// Bounded internal telemetry bus events flowing from collectors to persistence, alerting, and Tauri UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "camelCase")]
pub enum TelemetryEvent {
    SystemSnapshot(Box<SystemSnapshotBundle>),
    NetworkSnapshot(Box<NetworkSnapshot>),
    NetworkEvent(NetworkEvent),
    DnsReport(Box<DnsDiagnosticReport>),
    FirewallEvents(Vec<FirewallEvent>),
    JournalBatch(Vec<JournalEntry>),
    AlertUpdated(AlertRecord),
    SleepResume { sleeping: bool },
    VpnState(Vec<VpnSessionInfo>),
    ServiceSnapshots(Vec<ServiceSnapshot>),
    AuthState(AuthStatus),
    FeaturesChanged(Vec<FeatureStateDto>),
    DockerContainers(Vec<DockerContainerInfo>),
    DockerLogBatch(DockerLogBatch),
    DockerEvent(DockerEventRecord),
    Toast(UiToastPayload),
    Navigate(UiNavigatePayload),
}
