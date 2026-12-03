export type NavSection =
  | "overview"
  | "system"
  | "network"
  | "services"
  | "docker"
  | "dashboards"
  | "logs"
  | "alerts"
  | "settings";

export type NetworkingSubTab = "vpn" | "flow" | "firewall" | "dns";

export interface HostInfo {
  hostname: string;
  osName: string;
  osVersion: string;
  kernelVersion: string;
  arch: string;
  bootTimeUnix: number;
  cpuBrand: string;
  physicalCores: number;
  logicalCores: number;
  totalMemoryBytes: number;
}

export interface BatteryStatus {
  present: boolean;
  name: string;
  percentage: number;
  state: string;
  energyRateWatts: number | null;
  timeToEmptySecs: number | null;
  timeToFullSecs: number | null;
  healthPct: number | null;
  acConnected: boolean;
}

export interface SystemMetricsSnapshot {
  timestamp: string;
  uptimeSecs: number;
  cpuUsagePct: number;
  cpuPerCorePct: number[];
  cpuTempCelsius: number | null;
  loadAvg1m: number;
  loadAvg5m: number;
  loadAvg15m: number;
  ramTotalBytes: number;
  ramUsedBytes: number;
  ramAvailableBytes: number;
  ramUsagePct: number;
  swapTotalBytes: number;
  swapUsedBytes: number;
  swapUsagePct: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  diskReadBytesPerSec: number;
  diskWriteBytesPerSec: number;
  processCount: number;
  battery: BatteryStatus | null;
}

export interface DiskInfo {
  mountPoint: string;
  device: string;
  fsType: string;
  totalBytes: number;
  usedBytes: number;
  availableBytes: number;
  usagePct: number;
  inodesTotal: number;
  inodesUsed: number;
  inodesFree: number;
  inodeUsagePct: number;
  readBytesPerSec: number;
  writeBytesPerSec: number;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  cmd: string;
  user: string;
  cpuPct: number;
  memoryBytes: number;
  virtualMemoryBytes: number;
  status: string;
  threads: number;
  diskReadBytes: number;
  diskWriteBytes: number;
}

export interface SystemSnapshotBundle {
  host: HostInfo;
  metrics: SystemMetricsSnapshot;
  disks: DiskInfo[];
  topProcesses: ProcessInfo[];
}

export interface MetricHistoryPoint {
  timestamp: string;
  cpuUsagePct: number;
  cpuTempCelsius: number | null;
  ramUsagePct: number;
  swapUsagePct: number;
  loadAvg1m: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  diskReadBytesPerSec: number;
  diskWriteBytesPerSec: number;
}

export type FirewallAction = "BLOCK" | "ALLOW" | "AUDIT" | "UNKNOWN";

export interface FirewallEvent {
  id: number | null;
  timestamp: string;
  action: FirewallAction;
  sourceIp: string;
  destIp: string;
  sourcePort: number | null;
  destPort: number | null;
  protocol: string;
  interfaceIn: string | null;
  interfaceOut: string | null;
  mac: string | null;
  rulePrefix: string;
  sourceKind: string;
  repeatCount: number;
  rawSummary: string;
}

export interface FirewallIpSummary {
  sourceIp: string;
  totalEvents: number;
  blockCount: number;
  allowCount: number;
  topDestPorts: number[];
  interfaces: string[];
  firstSeen: string;
  lastSeen: string;
  isBurst: boolean;
}

export interface FirewallStatus {
  ufwInstalled: boolean;
  nftInstalled: boolean;
  ufwActive: boolean | null;
  logPath: string;
  logReadable: boolean;
  permissionError: string | null;
  readOnlyMode: boolean;
  events24h: number;
  blocked24h: number;
  allowed24h: number;
  activeBurstIps: string[];
}

export type DnsRcode =
  | "NOERROR"
  | "FORMERR"
  | "SERVFAIL"
  | "NXDOMAIN"
  | "REFUSED"
  | "TIMEOUT"
  | "NETWORKERROR"
  | "OTHER";

export interface DnsProbeResult {
  id: number | null;
  timestamp: string;
  server: string;
  domain: string;
  rcode: DnsRcode;
  latencyMs: number;
  resolvedIps: string[];
  success: boolean;
  errorDetail: string | null;
}

export type DnsDiagnosisCause =
  | "healthy"
  | "dnsFailure"
  | "internetDown"
  | "vpnTransitionIssue"
  | "partialFailure";

export interface DnsDiagnosticReport {
  timestamp: string;
  configuredServers: string[];
  activeDnsServer: string | null;
  resolverMode: string;
  serverChanged: boolean;
  previousServers: string[];
  internetReachable: boolean;
  dnsHealthy: boolean;
  vpnActive: boolean;
  suspectedCause: DnsDiagnosisCause;
  probes: DnsProbeResult[];
  recommendations: string[];
}

export type NetworkInterfaceKind =
  | "wifi"
  | "ethernet"
  | "vpn"
  | "bridge"
  | "veth"
  | "loopback"
  | "virtual";

export interface NetworkRouteSummary {
  destination: string;
  gateway: string | null;
  interface: string;
  metric: number | null;
}

export interface NetworkInterfaceInfo {
  name: string;
  operState: string;
  mac: string | null;
  ipv4Addrs: string[];
  ipv6Addrs: string[];
  mtu: number;
  isWireless: boolean;
  isVpn: boolean;
  kind?: NetworkInterfaceKind;
  master?: string | null;
  rxBytes: number;
  txBytes: number;
  rxPackets: number;
  txPackets: number;
  rxErrors: number;
  txErrors: number;
  rxDrops: number;
  txDrops: number;
  rxRateBps: number;
  txRateBps: number;
}

export interface WifiStatus {
  available: boolean;
  connected: boolean;
  interface: string | null;
  ssid: string | null;
  bssid: string | null;
  frequencyMhz: number | null;
  channel: number | null;
  signalDbm: number | null;
  signalQualityPct: number | null;
  noiseDbm: number | null;
  rxBitrateMbps: number | null;
  txBitrateMbps: number | null;
  txRetries: number | null;
  linkState: string;
}

export interface VpnConnection {
  name: string;
  provider: string;
  state: string;
  interface: string | null;
  localIp: string | null;
  remoteIp: string | null;
  serviceUnit: string | null;
  details: string;
}

export interface OpenVpn3ProfileInfo {
  name: string;
  dbusPath: string | null;
  persistent: boolean;
  activeState: string;
  activeSessionPath: string | null;
  serviceUnit: string | null;
  managedBy: string;
  details: string;
}

export interface OpenVpn3AuthPrompt {
  sessionPath: string;
  configName: string;
  authKind: string;
  authUrl: string | null;
  message: string;
  timestamp: string;
}

export interface NetworkPingStats {
  target: string;
  transmitted: number;
  received: number;
  packetLossPct: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
}

export interface NetworkEvent {
  id: number | null;
  timestamp: string;
  eventType: string;
  interface: string | null;
  summary: string;
  details: string;
}

export interface NetworkSnapshot {
  timestamp: string;
  interfaces: NetworkInterfaceInfo[];
  defaultGateway: string | null;
  defaultInterface: string | null;
  nmConnectivity: string;
  wifi: WifiStatus;
  vpnConnections: VpnConnection[];
  pingStats: NetworkPingStats[];
  routes?: NetworkRouteSummary[];
  listeningTcpCount?: number | null;
  listeningUdpCount?: number | null;
}

export interface JournalEntry {
  cursor: string;
  timestamp: string;
  unit: string | null;
  syslogIdentifier: string | null;
  pid: number | null;
  uid?: number | null;
  username?: string | null;
  scope?: "user" | "system" | null;
  priority: number;
  severity: string;
  category: string;
  hostname: string | null;
  message: string;
}

export interface JournalRetentionInfo {
  diskUsage: string;
  configuredMaxUse: string | null;
  configuredMaxFileSec: string | null;
  configPath: string;
  permissionError: string | null;
}

export type AlertSeverity = "info" | "warning" | "critical";
export type AlertState = "active" | "acknowledged" | "resolved";

export interface AlertRecord {
  id: string;
  fingerprint: string;
  category: string;
  severity: AlertSeverity;
  state: AlertState;
  title: string;
  message: string;
  source: string;
  metricValue: number | null;
  thresholdValue: number | null;
  firstTriggeredAt: string;
  lastTriggeredAt: string;
  occurrenceCount: number;
  acknowledgedAt: string | null;
  resolvedAt: string | null;
  cooldownUntil: string | null;
  notified: boolean;
}

export interface StorageStats {
  dbPath: string;
  dbSizeBytes: number;
  maxDbSizeMb: number;
  retentionDays: number;
  metricsCount: number;
  firewallCount: number;
  dnsCount: number;
  networkEventsCount: number;
  alertsCount: number;
  oldestRecordTs: string | null;
}

export interface SentinelConfig {
  intervals: {
    systemSecs: number;
    diskSecs: number;
    networkSecs: number;
    dnsSecs: number;
    firewallSecs: number;
    journalPollMs: number;
    retentionCleanupSecs: number;
  };
  retention: {
    retentionDays: number;
    maxDbSizeMb: number;
    journaldMaxUseMb: number;
  };
  thresholds: {
    cpuWarnPct: number;
    cpuCritPct: number;
    memoryWarnPct: number;
    memoryCritPct: number;
    diskWarnPct: number;
    diskCritPct: number;
    inodeWarnPct: number;
    inodeCritPct: number;
    firewallBurstCount: number;
    firewallBurstWindowSecs: number;
    alertCooldownSecs: number;
  };
  dns: {
    testDomains: string[];
    referenceResolvers: string[];
    timeoutMs: number;
  };
  network: {
    pingTargets: string[];
    ufwLogPath: string;
  };
  notifications: {
    enabled: boolean;
    minSeverity: AlertSeverity;
    showDesktopResolved: boolean;
    categories: Record<string, boolean>;
    quietHoursEnabled: boolean;
    quietHoursStart: string;
    quietHoursEnd: string;
    persistCritical: boolean;
    showDetailsWhenLocked: boolean;
    mirrorInAppToasts?: boolean;
  };
  security: {
    firewallReadOnly: boolean;
    autoRestartServices: boolean;
    autoModifyDns: boolean;
    exposeLocalApi: boolean;
  };
  autostartEnabled: boolean;
  startMinimized: boolean;
  auth: {
    required: boolean;
    idleLockMinutes: number;
  };
  vpn: {
    connectTimeoutSecs: number;
    allowCompression?: "asym" | "yes" | "no";
  };
  serviceTargets: string[];
  features: Record<string, boolean>;
  docker: {
    socketPath: string;
    maxStreams: number;
    redactSecrets: boolean;
    pollSecs: number;
    statsMaxContainers: number;
  };
  newFeaturesNoticeSeen: boolean;
}

export interface CommandError {
  code: string;
  message: string;
  hint?: string | null;
  retryAfterSecs?: number | null;
}

export type FeatureId =
  | "firewallMonitor"
  | "dnsDiagnostics"
  | "journalViewer"
  | "vpnManager"
  | "serviceMonitoring"
  | "dashboards"
  | "dockerLogs";

export interface FeatureStateDto {
  id: FeatureId;
  label: string;
  description: string;
  defaultEnabled: boolean;
  enabled: boolean;
  requires: string | null;
  resourceNote: string;
}

export type AuthLockState = "unset" | "locked" | "unlocked";

export interface AuthStatus {
  status: AuthLockState;
  retryAfterSecs: number;
  required: boolean;
  idleLockMinutes: number;
}

export type VpnSessionState =
  | "disconnected"
  | "connecting"
  | "awaiting-auth"
  | "connected"
  | "disconnecting"
  | "error";

export interface VpnSessionInfo {
  profile: string;
  configPath: string | null;
  sessionPath: string | null;
  state: VpnSessionState;
  since: string | null;
  connectedSecs: number | null;
  interface: string | null;
  localIp: string | null;
  remoteIp: string | null;
  bytesIn: number;
  bytesOut: number;
  message: string;
  timeoutRemainingSecs: number | null;
  oauthPending: boolean;
}

export interface VpnEventRecord {
  id: number;
  timestamp: string;
  profile: string;
  action: string;
  outcome: string;
  detail: string | null;
}

export interface ServiceSnapshot {
  timestamp: string;
  unit: string;
  activeState: string;
  subState: string;
  cgroupAccounting: boolean;
  cpuPercent: number | null;
  memoryBytes: number | null;
  tasks: number | null;
  ioReadBps: number | null;
  ioWriteBps: number | null;
  restarts: number;
  activeEnterTimestampUsec: number | null;
  uptimeSecs: number | null;
}

export interface ServiceUnitCandidate {
  unit: string;
  description: string;
  activeState: string;
  subState: string;
  watched: boolean;
  suggested: boolean;
}

export interface ServiceDetail {
  snapshot: ServiceSnapshot;
  history: ServiceSnapshot[];
  journalLines: JournalEntry[];
}

export interface MetricCatalogEntry {
  name: string;
  unit: string;
  description: string;
  sourceFeature: string | null;
  labelKeys: string[];
  knownLabels: Record<string, string[]>;
}

export interface MetricSeriesQuery {
  metric: string;
  labels: Record<string, string>;
  alias?: string | null;
}

export interface MetricQueryRequest {
  series: MetricSeriesQuery[];
  from: string;
  to: string;
  stepSecs?: number | null;
}

export interface MetricDataPoint {
  timestamp: string;
  value: number;
  label?: string | null;
}

export interface MetricSeriesResult {
  metric: string;
  unit: string;
  label: string;
  points: MetricDataPoint[];
}

export type PanelType =
  | "time-series"
  | "stat"
  | "gauge"
  | "bar"
  | "table"
  | "state-timeline"
  | "heatmap";

export interface PanelThreshold {
  value: number;
  tone: "ok" | "warn" | "crit" | string;
  label?: string | null;
}

export interface PanelDef {
  id: string;
  title: string;
  panelType: PanelType;
  x: number;
  y: number;
  w: number;
  h: number;
  unit: string;
  queries: MetricSeriesQuery[];
  thresholds: PanelThreshold[];
}

export interface DashboardDef {
  id: string;
  title: string;
  builtin: boolean;
  updatedAt: string;
  panels: PanelDef[];
}

export type NotificationCategory =
  | "alerts"
  | "system"
  | "network"
  | "vpn"
  | "services"
  | "docker"
  | "firewall"
  | "dns"
  | "journal";

export interface NotificationCapabilitiesStatus {
  serverReachable: boolean;
  supportsActions: boolean;
  supportsPersistence: boolean;
  supportsBodyMarkup: boolean;
  mutedUntil: string | null;
  lastError: string | null;
  desktopEntryId?: string | null;
  resolvedDesktopFile?: boolean;
  gnomeBannersEnabled?: boolean | null;
  runningAsRoot?: boolean;
  sessionBusAvailable?: boolean;
  lastDeliveredId?: number | null;
}

export interface NotificationTestOutcome {
  desktopDelivered: boolean;
  dbusNotificationId: number | null;
  fallbackToastShown: boolean;
  suppressedReason: string | null;
  error: string | null;
  summary: string;
  capabilities: NotificationCapabilitiesStatus;
}

export interface UiToastPayload {
  category: string;
  severity: AlertSeverity;
  title: string;
  body: string;
  target: string | null;
  timestamp: string;
}

export interface UiNavigatePayload {
  route: string;
  param: string | null;
}

export type DockerConnectionState =
  | "ok"
  | "not-installed"
  | "daemon-not-running"
  | "permission-denied"
  | "error";

export interface DockerStatusDto {
  state: DockerConnectionState;
  socketPath: string;
  version: string | null;
  apiVersion: string | null;
  message: string;
  hint: string | null;
}

export interface DockerContainerInfo {
  id: string;
  shortId: string;
  name: string;
  image: string;
  state: string;
  health: string | null;
  status: string;
  composeProject: string | null;
  createdUnix: number;
  restarts: number;
  ports: string[];
  cpuPercent: number | null;
  memoryBytes: number | null;
  netRxBps: number | null;
  netTxBps: number | null;
}

export interface DockerContainerDetail {
  container: DockerContainerInfo;
  exitCode: number | null;
  oomKilled: boolean;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface DockerLogLine {
  stream: string;
  timestamp: string | null;
  text: string;
  level: string;
  truncated: boolean;
}

export interface DockerLogBatch {
  containerId: string;
  lines: DockerLogLine[];
  droppedCount: number;
  streamEnded: boolean;
  endReason: string | null;
}

export interface DockerEventRecord {
  id: number;
  timestamp: string;
  container: string;
  action: string;
  detail: string | null;
}

export type DockerExportFormat = "txt" | "json" | "csv";
