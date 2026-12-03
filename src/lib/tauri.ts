import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AlertRecord,
  AuthStatus,
  AuthorLicenseInfo,
  AvFinding,
  DashboardDef,
  DnsDiagnosticReport,
  DockerContainerDetail,
  DockerContainerInfo,
  DockerEventRecord,
  DockerExportFormat,
  DockerLogLine,
  DockerStatusDto,
  FeatureId,
  FeatureStateDto,
  FirewallEvent,
  FirewallIpSummary,
  FirewallQueryResult,
  FirewallStatus,
  IpLookupRecord,
  JournalEntry,
  JournalRetentionInfo,
  MetricCatalogEntry,
  MetricHistoryPoint,
  MetricQueryRequest,
  MetricSeriesResult,
  NetworkEvent,
  NetworkSnapshot,
  NotificationCapabilitiesStatus,
  NotificationTestOutcome,
  OpenVpn3AuthPrompt,
  OpenVpn3ProfileInfo,
  ScanRunRecord,
  SecurityOverviewDto,
  SkopraConfig,
  ServiceDetail,
  ServiceSnapshot,
  ServiceUnitCandidate,
  StorageStats,
  SystemSnapshotBundle,
  VpnEventRecord,
  VpnSessionInfo,
} from "@/types/telemetry";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function safeInvoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(`Tauri IPC unavailable in standalone browser preview (command: ${command})`);
  }
  return invoke<T>(command, args);
}

export const skopraApi = {
  // Phase 14 Auth
  getAuthStatus: () => safeInvoke<AuthStatus>("get_auth_status"),
  setInitialPassword: (password: string) =>
    safeInvoke<AuthStatus>("set_initial_password", { password }),
  login: (password: string) => safeInvoke<AuthStatus>("login", { password }),
  logout: () => safeInvoke<AuthStatus>("logout"),
  lockApp: () => safeInvoke<AuthStatus>("lock_app"),
  changePassword: (currentPassword: string, newPassword: string, confirmed: boolean) =>
    safeInvoke<void>("change_password", { currentPassword, newPassword, confirmed }),
  setIdleLock: (minutes: number, confirmed: boolean) =>
    safeInvoke<AuthStatus>("set_idle_lock", { minutes, confirmed }),
  setAuthRequired: (required: boolean, currentPassword: string | null, confirmed: boolean) =>
    safeInvoke<AuthStatus>("set_auth_required", { required, currentPassword, confirmed }),

  getInitialState: () =>
    safeInvoke<{
      system: SystemSnapshotBundle | null;
      network: NetworkSnapshot | null;
      dns: DnsDiagnosticReport | null;
      firewallStatus: FirewallStatus | null;
      services: ServiceSnapshot[];
      vpnSessions: VpnSessionInfo[];
      alerts: AlertRecord[];
      config: SkopraConfig;
      features: FeatureStateDto[];
      storage: StorageStats;
      paused: boolean;
    }>("get_initial_state"),

  refreshAll: () => safeInvoke<void>("refresh_all"),
  toggleCollectionPaused: (paused: boolean) =>
    safeInvoke<boolean>("toggle_collection_paused", { paused }),

  getMetricHistory: (hours: number) =>
    safeInvoke<MetricHistoryPoint[]>("get_metric_history", { hours }),

  getFirewallEvents: (params: {
    action?: string;
    ipFilter?: string;
    search?: string;
    hours?: number;
    limit?: number;
  }) => safeInvoke<FirewallEvent[]>("get_firewall_events", params),

  getFirewallIpSummaries: (hours: number) =>
    safeInvoke<FirewallIpSummary[]>("get_firewall_ip_summaries", { hours }),

  getFirewallStatus: () => safeInvoke<FirewallStatus>("get_firewall_status"),

  queryFirewallLogs: (params: {
    query: string;
    hours?: number;
    from?: string;
    to?: string;
    limit?: number;
  }) => safeInvoke<FirewallQueryResult>("query_firewall_logs", params),

  lookupIpInfo: (ip: string, forceRefresh?: boolean) =>
    safeInvoke<IpLookupRecord>("lookup_ip_info", { ip, forceRefresh }),

  exportFirewallLogs: (params: {
    query: string;
    hours?: number;
    format: "json" | "csv" | "log";
    targetPath: string;
  }) => safeInvoke<string>("export_firewall_logs", params),

  runDnsDiagnostics: () => safeInvoke<DnsDiagnosticReport>("run_dns_diagnostics"),
  getDnsHistory: (hours: number) => safeInvoke<DnsDiagnosticReport[]>("get_dns_history", { hours }),

  getNetworkSnapshot: () => safeInvoke<NetworkSnapshot>("get_network_snapshot"),
  getNetworkEvents: (hours: number) => safeInvoke<NetworkEvent[]>("get_network_events", { hours }),

  queryJournalLogs: (params: {
    minPriority?: number;
    unit?: string;
    category?: string;
    search?: string;
    sinceMinutes?: number;
    limit?: number;
    scope?: "all" | "user" | "system";
    uidFilter?: number;
  }) => safeInvoke<JournalEntry[]>("query_journal_logs", params),

  exportJournalLogs: (params: {
    format: "json" | "csv";
    destPath: string;
    minPriority?: number;
    unit?: string;
    category?: string;
    search?: string;
    sinceMinutes?: number;
    scope?: "all" | "user" | "system";
    uidFilter?: number;
  }) => safeInvoke<string>("export_journal_logs", params),

  getJournalRetentionInfo: () =>
    safeInvoke<JournalRetentionInfo>("get_journal_retention_info"),

  getAlerts: (stateFilter?: string) =>
    safeInvoke<AlertRecord[]>("get_alerts", { stateFilter }),
  acknowledgeAlert: (id: string) => safeInvoke<AlertRecord>("acknowledge_alert", { id }),
  resolveAlert: (id: string) => safeInvoke<AlertRecord>("resolve_alert", { id }),
  sendTestNotification: (category?: string) =>
    safeInvoke<NotificationTestOutcome>("send_test_notification", { category }),
  getNotificationStatus: () =>
    safeInvoke<NotificationCapabilitiesStatus>("get_notification_status"),
  snoozeNotifications: (fingerprint: string, minutes: number) =>
    safeInvoke<void>("snooze_notifications", { fingerprint, minutes }),
  muteNotifications: (untilHours: number | null) =>
    safeInvoke<NotificationCapabilitiesStatus>("mute_notifications", { untilHours }),

  // Phase 16 Feature Toggles
  getFeatures: () => safeInvoke<FeatureStateDto[]>("get_features"),
  setFeature: (featureId: FeatureId, enabled: boolean, confirmed: boolean) =>
    safeInvoke<FeatureStateDto[]>("set_feature", { featureId, enabled, confirmed }),
  deleteFeatureData: (featureId: FeatureId, confirmed: boolean) =>
    safeInvoke<number>("delete_feature_data", { featureId, confirmed }),
  dismissNewFeaturesNotice: () => safeInvoke<void>("dismiss_new_features_notice"),

  getConfig: () => safeInvoke<SkopraConfig>("get_config"),
  updateConfig: (config: SkopraConfig, confirmed: boolean) =>
    safeInvoke<SkopraConfig>("update_config", { config, confirmed }),

  getStorageStats: () => safeInvoke<StorageStats>("get_storage_stats"),
  runRetentionCleanup: () => safeInvoke<StorageStats>("run_retention_cleanup"),
  backupDatabase: (destPath: string) =>
    safeInvoke<string>("backup_database", { destPath }),
  restoreDatabase: (srcPath: string, confirmed: boolean) =>
    safeInvoke<StorageStats>("restore_database", { srcPath, confirmed }),

  setAutostart: (enabled: boolean, confirmed: boolean) =>
    safeInvoke<boolean>("set_autostart", { enabled, confirmed }),

  listOpenVpn3Profiles: () =>
    safeInvoke<OpenVpn3ProfileInfo[]>("list_openvpn3_profiles_cmd"),
  importOpenVpn3Profile: (params: {
    name: string;
    ovpnContent: string;
    overwrite: boolean;
    confirmed: boolean;
  }) => safeInvoke<OpenVpn3ProfileInfo>("import_openvpn3_profile_cmd", params),
  removeOpenVpn3Profile: (name: string, confirmed: boolean) =>
    safeInvoke<void>("remove_openvpn3_profile_cmd", { name, confirmed }),
  connectOpenVpn3Profile: (params: {
    name: string;
    openBrowser: boolean;
    confirmed: boolean;
  }) => safeInvoke<OpenVpn3AuthPrompt>("connect_openvpn3_profile_cmd", params),
  disconnectOpenVpn3Profile: (name: string, confirmed: boolean) =>
    safeInvoke<void>("disconnect_openvpn3_profile_cmd", { name, confirmed }),
  cancelVpnConnect: (name: string) =>
    safeInvoke<void>("cancel_vpn_connect_cmd", { name }),
  getVpnSessions: () => safeInvoke<VpnSessionInfo[]>("get_vpn_sessions"),
  getVpnEvents: (hours?: number) =>
    safeInvoke<VpnEventRecord[]>("get_vpn_events", { hours }),
  getVpnOAuthUrl: (name: string) =>
    safeInvoke<string | null>("get_vpn_oauth_url_cmd", { name }),
  openVpnOAuthUrl: (url: string) =>
    safeInvoke<void>("open_vpn_oauth_url_cmd", { url }),

  // Phase 15 Services & Dashboards
  getServiceList: () => safeInvoke<string[]>("get_service_list"),
  discoverServices: () => safeInvoke<ServiceUnitCandidate[]>("discover_services"),
  saveServiceTarget: (unit: string) => safeInvoke<string[]>("save_service_target", { unit }),
  deleteServiceTarget: (unit: string) => safeInvoke<string[]>("delete_service_target", { unit }),
  getServiceSnapshots: () => safeInvoke<ServiceSnapshot[]>("get_service_snapshots"),
  getServiceDetail: (unit: string, hours?: number) =>
    safeInvoke<ServiceDetail>("get_service_detail", { unit, hours }),

  getMetricCatalog: () => safeInvoke<MetricCatalogEntry[]>("get_metric_catalog"),
  queryMetrics: (req: MetricQueryRequest) =>
    safeInvoke<MetricSeriesResult[]>("query_metrics", { req }),
  listDashboards: () => safeInvoke<DashboardDef[]>("list_dashboards"),
  getDashboard: (id: string) => safeInvoke<DashboardDef>("get_dashboard", { id }),
  saveDashboard: (dashboard: DashboardDef) =>
    safeInvoke<DashboardDef>("save_dashboard", { dashboard }),
  duplicateDashboard: (sourceId: string, newTitle: string) =>
    safeInvoke<DashboardDef>("duplicate_dashboard", { sourceId, newTitle }),
  deleteDashboard: (id: string, confirmed: boolean) =>
    safeInvoke<void>("delete_dashboard", { id, confirmed }),

  // Phase 18 Docker Logs & Containers
  getDockerStatus: () => safeInvoke<DockerStatusDto>("get_docker_status"),
  listDockerContainers: () => safeInvoke<DockerContainerInfo[]>("list_docker_containers"),
  getDockerContainerDetail: (id: string) =>
    safeInvoke<DockerContainerDetail>("get_docker_container_detail", { id }),
  startDockerLogStream: (params: {
    id: string;
    tail?: number;
    since?: string;
    regexFilter?: string;
  }) => safeInvoke<void>("start_docker_log_stream", params),
  stopDockerLogStream: (id: string) => safeInvoke<void>("stop_docker_log_stream", { id }),
  setDockerLogPaused: (id: string, paused: boolean) =>
    safeInvoke<void>("set_docker_log_paused", { id, paused }),
  exportDockerLogs: (params: {
    lines: DockerLogLine[];
    format: DockerExportFormat;
    destPath: string;
    includeSecrets: boolean;
    confirmed: boolean;
  }) => safeInvoke<string>("export_docker_logs", params),
  getDockerEvents: (hours?: number) =>
    safeInvoke<DockerEventRecord[]>("get_docker_events", { hours }),

  // Author, Registered License & Security Scanner (Antivirus + CVE)
  getAuthorLicense: () => safeInvoke<AuthorLicenseInfo>("get_author_license"),
  getSecurityOverview: () => safeInvoke<SecurityOverviewDto>("get_security_overview"),
  runSecurityScan: (mode?: "full" | "av_only" | "cve_only") =>
    safeInvoke<ScanRunRecord>("run_security_scan", { mode }),
  cancelSecurityScan: () => safeInvoke<boolean>("cancel_security_scan"),
  quarantineAvFinding: (findingId: string, confirmed: boolean) =>
    safeInvoke<AvFinding>("quarantine_av_finding", { findingId, confirmed }),
  applyCveFix: (packageName: string, confirmed: boolean) =>
    safeInvoke<string>("apply_cve_fix", { packageName, confirmed }),

  onTelemetryEvent: async <T>(
    eventName: string,
    handler: (payload: T) => void
  ): Promise<UnlistenFn> => {
    if (!isTauriRuntime()) return () => {};
    return listen<T>(eventName, (event) => handler(event.payload));
  },
};
