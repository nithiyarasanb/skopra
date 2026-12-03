import { create } from "zustand";
import { skopraApi, isTauriRuntime } from "@/lib/tauri";
import { useAuthStore, extractCommandError } from "@/store/useAuthStore";
import { useFeatureStore } from "@/store/useFeatureStore";
import { useDockerLogStore } from "@/store/useDockerLogStore";
import {
  applyThemeToDocument,
  getInitialMatrixRain,
  getInitialTheme,
  saveMatrixRainPreference,
  type ThemeId,
} from "@/lib/themes";
import type {
  AlertRecord,
  AuthorLicenseInfo,
  DnsDiagnosticReport,
  DockerContainerInfo,
  DockerEventRecord,
  DockerLogBatch,
  DockerStatusDto,
  FeatureStateDto,
  FirewallEvent,
  FirewallIpSummary,
  FirewallQueryResult,
  FirewallStatus,
  IpLookupRecord,
  JournalEntry,
  JournalRetentionInfo,
  MetricHistoryPoint,
  NavSection,
  NetworkEvent,
  NetworkingSubTab,
  NetworkSnapshot,
  NotificationCapabilitiesStatus,
  NotificationTestOutcome,
  OpenVpn3AuthPrompt,
  OpenVpn3ProfileInfo,
  ScanProgressPayload,
  ScanRunRecord,
  SecurityOverviewDto,
  SkopraConfig,
  ServiceDetail,
  ServiceSnapshot,
  ServiceUnitCandidate,
  StorageStats,
  SystemSnapshotBundle,
  UiNavigatePayload,
  UiToastPayload,
  VpnEventRecord,
  VpnSessionInfo,
} from "@/types/telemetry";

const MAX_LIVE_HISTORY = 360;
const MAX_JOURNAL_BUFFER = 500;
const MAX_FIREWALL_BUFFER = 500;
const MAX_TOASTS = 5;

export interface ToastItem extends UiToastPayload {
  id: string;
}

interface SkopraState {
  activeSection: NavSection;
  networkingTab: NetworkingSubTab;
  selectedServiceUnit: string | null;
  selectedDockerContainerId: string | null;
  highlightedAlertId: string | null;
  timeRangeHours: number;
  theme: ThemeId;
  matrixRainEnabled: boolean;
  paused: boolean;
  initialized: boolean;
  tauriConnected: boolean;
  lastError: string | null;

  system: SystemSnapshotBundle | null;
  history: MetricHistoryPoint[];
  network: NetworkSnapshot | null;
  networkEvents: NetworkEvent[];
  openVpn3Profiles: OpenVpn3ProfileInfo[];
  openVpn3AuthPrompt: OpenVpn3AuthPrompt | null;
  vpnSessions: VpnSessionInfo[];
  vpnEvents: VpnEventRecord[];
  dns: DnsDiagnosticReport | null;
  dnsHistory: DnsDiagnosticReport[];
  firewallStatus: FirewallStatus | null;
  firewallEvents: FirewallEvent[];
  firewallIpSummaries: FirewallIpSummary[];
  firewallQuery: string;
  firewallQueryHours: number;
  firewallQueryResult: FirewallQueryResult | null;
  firewallQueryLoading: boolean;
  ipLookupTarget: string | null;
  ipLookupResult: IpLookupRecord | null;
  ipLookupLoading: boolean;
  ipLookupError: string | null;
  securityOverview: SecurityOverviewDto | null;
  scanProgress: ScanProgressPayload | null;
  scanBusy: boolean;
  authorLicense: AuthorLicenseInfo | null;
  services: ServiceSnapshot[];
  serviceCandidates: ServiceUnitCandidate[];
  serviceDetail: ServiceDetail | null;
  dockerStatus: DockerStatusDto | null;
  dockerContainers: DockerContainerInfo[];
  dockerEvents: DockerEventRecord[];
  notificationStatus: NotificationCapabilitiesStatus | null;
  lastNotificationTest: NotificationTestOutcome | null;
  toasts: ToastItem[];
  journalEntries: JournalEntry[];
  journalRetention: JournalRetentionInfo | null;
  alerts: AlertRecord[];
  config: SkopraConfig | null;
  storage: StorageStats | null;

  setActiveSection: (section: NavSection) => void;
  setNetworkingTab: (tab: NetworkingSubTab) => void;
  setSelectedServiceUnit: (unit: string | null) => void;
  setSelectedDockerContainerId: (id: string | null) => void;
  setHighlightedAlertId: (id: string | null) => void;
  navigateTarget: (route: string, param?: string | null) => void;
  dismissToast: (id: string) => void;
  pushToast: (toast: UiToastPayload) => void;
  setTimeRangeHours: (hours: number) => void;
  setTheme: (theme: ThemeId) => void;
  setMatrixRainEnabled: (enabled: boolean) => void;
  clearError: () => void;
  bootstrap: () => Promise<() => void>;
  loadUnlockedTelemetry: () => Promise<void>;
  loadHistory: (hours: number) => Promise<void>;
  refreshAll: () => Promise<void>;
  togglePaused: (paused: boolean) => Promise<void>;
  runDnsDiagnostics: () => Promise<void>;
  fetchFirewallData: (filters?: {
    action?: string;
    ipFilter?: string;
    search?: string;
    hours?: number;
  }) => Promise<void>;
  setFirewallQuery: (query: string) => void;
  setFirewallQueryHours: (hours: number) => void;
  queryFirewallExplorer: (opts?: {
    query?: string;
    hours?: number;
    from?: string;
    to?: string;
    limit?: number;
  }) => Promise<FirewallQueryResult | null>;
  exportFirewallLogs: (params: {
    query: string;
    hours?: number;
    format: "json" | "csv" | "log";
    targetPath: string;
  }) => Promise<string>;
  openIpLookup: (ip: string, forceRefresh?: boolean) => Promise<IpLookupRecord | null>;
  closeIpLookup: () => void;
  fetchSecurityOverview: () => Promise<void>;
  triggerSecurityScan: (mode?: "full" | "av_only" | "cve_only") => Promise<ScanRunRecord | null>;
  cancelSecurityScan: () => Promise<void>;
  quarantineAvFinding: (findingId: string, confirmed: boolean) => Promise<void>;
  applyCveFix: (packageName: string, confirmed: boolean) => Promise<string>;
  fetchAuthorLicense: () => Promise<void>;
  fetchJournalLogs: (filters?: {
    minPriority?: number;
    unit?: string;
    category?: string;
    search?: string;
    sinceMinutes?: number;
    scope?: "all" | "user" | "system";
    uidFilter?: number;
  }) => Promise<void>;
  acknowledgeAlert: (id: string) => Promise<void>;
  resolveAlert: (id: string) => Promise<void>;
  sendTestNotification: (category?: string) => Promise<NotificationTestOutcome | null>;
  fetchNotificationStatus: () => Promise<void>;
  muteNotifications: (untilHours: number | null) => Promise<void>;
  snoozeNotifications: (fingerprint: string, minutes: number) => Promise<void>;
  updateConfig: (cfg: SkopraConfig, confirmed: boolean) => Promise<void>;
  dismissNewFeaturesNotice: () => Promise<void>;
  runRetentionCleanup: () => Promise<void>;
  fetchOpenVpn3Profiles: () => Promise<void>;
  fetchVpnData: () => Promise<void>;
  cancelVpnConnect: (name: string) => Promise<void>;
  fetchVpnOAuthUrl: (name: string) => Promise<string | null>;
  fetchServicesData: () => Promise<void>;
  fetchServiceDetail: (unit: string, hours?: number) => Promise<void>;
  saveServiceTarget: (unit: string) => Promise<void>;
  deleteServiceTarget: (unit: string) => Promise<void>;
  fetchDockerData: () => Promise<void>;
  importOpenVpn3Profile: (
    name: string,
    ovpnContent: string,
    overwrite: boolean,
    confirmed: boolean
  ) => Promise<OpenVpn3ProfileInfo>;
  connectOpenVpn3Profile: (
    name: string,
    openBrowser: boolean,
    confirmed: boolean
  ) => Promise<OpenVpn3AuthPrompt>;
  disconnectOpenVpn3Profile: (name: string, confirmed: boolean) => Promise<void>;
  removeOpenVpn3Profile: (name: string, confirmed: boolean) => Promise<void>;
  openVpnOAuthUrl: (url: string) => Promise<void>;
  clearVpnAuthPrompt: () => void;
}

export const useSkopraStore = create<SkopraState>((set, get) => ({
  activeSection: "overview",
  networkingTab: "vpn",
  selectedServiceUnit: null,
  selectedDockerContainerId: null,
  highlightedAlertId: null,
  timeRangeHours: 1,
  theme: getInitialTheme(),
  matrixRainEnabled: getInitialMatrixRain(),
  paused: false,
  initialized: false,
  tauriConnected: isTauriRuntime(),
  lastError: null,

  system: null,
  history: [],
  network: null,
  networkEvents: [],
  openVpn3Profiles: [],
  openVpn3AuthPrompt: null,
  vpnSessions: [],
  vpnEvents: [],
  dns: null,
  dnsHistory: [],
  firewallStatus: null,
  firewallEvents: [],
  firewallIpSummaries: [],
  firewallQuery: "",
  firewallQueryHours: 24,
  firewallQueryResult: null,
  firewallQueryLoading: false,
  ipLookupTarget: null,
  ipLookupResult: null,
  ipLookupLoading: false,
  ipLookupError: null,
  securityOverview: null,
  scanProgress: null,
  scanBusy: false,
  authorLicense: null,
  services: [],
  serviceCandidates: [],
  serviceDetail: null,
  dockerStatus: null,
  dockerContainers: [],
  dockerEvents: [],
  notificationStatus: null,
  lastNotificationTest: null,
  toasts: [],
  journalEntries: [],
  journalRetention: null,
  alerts: [],
  config: null,
  storage: null,

  setActiveSection: (activeSection) => set({ activeSection }),
  setNetworkingTab: (networkingTab) => set({ networkingTab }),
  setSelectedServiceUnit: (selectedServiceUnit) => set({ selectedServiceUnit }),
  setSelectedDockerContainerId: (selectedDockerContainerId) => set({ selectedDockerContainerId }),
  setHighlightedAlertId: (highlightedAlertId) => set({ highlightedAlertId }),

  navigateTarget: (route, param) => {
    const clean = route.trim();
    if (clean.startsWith("/docker")) {
      const containerFromQuery = clean.includes("container=")
        ? decodeURIComponent(clean.split("container=")[1]?.split("&")[0] ?? "")
        : param ?? null;
      set({
        activeSection: "docker",
        selectedDockerContainerId: containerFromQuery || null,
      });
      return;
    }
    if (clean.startsWith("/services")) {
      const unitSlug = clean.replace(/^\/services\/?/, "") || param || null;
      set({
        activeSection: "services",
        selectedServiceUnit: unitSlug ? decodeURIComponent(unitSlug) : null,
      });
      return;
    }
    if (clean.startsWith("/security")) {
      set({ activeSection: "security" });
      return;
    }
    if (clean.startsWith("/alerts")) {
      const alertId = clean.includes("id=")
        ? decodeURIComponent(clean.split("id=")[1]?.split("&")[0] ?? "")
        : param ?? null;
      set({ activeSection: "alerts", highlightedAlertId: alertId || null });
      return;
    }
    if (clean.startsWith("/network")) {
      set({ activeSection: "network", networkingTab: "vpn" });
      return;
    }
    if (clean.startsWith("/dashboards")) {
      set({ activeSection: "dashboards" });
      return;
    }
    if (clean.startsWith("/firewall")) {
      set({ activeSection: "network", networkingTab: "firewall" });
      return;
    }
    if (clean.startsWith("/dns")) {
      set({ activeSection: "network", networkingTab: "dns" });
      return;
    }
    if (clean.startsWith("/logs")) {
      set({ activeSection: "logs" });
      return;
    }
    if (clean.startsWith("/system")) {
      set({ activeSection: "system" });
      return;
    }
    if (clean.startsWith("/settings")) {
      set({ activeSection: "settings" });
      return;
    }
    set({ activeSection: "overview" });
  },

  dismissToast: (id) =>
    set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  pushToast: (toast) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    set((s) => ({
      toasts: [{ ...toast, id }, ...s.toasts].slice(0, MAX_TOASTS),
    }));
    window.setTimeout(() => {
      get().dismissToast(id);
    }, 8000);
  },

  setTimeRangeHours: (timeRangeHours) => {
    set({ timeRangeHours });
    void get().loadHistory(timeRangeHours);
  },
  setTheme: (theme) => {
    applyThemeToDocument(theme);
    set({ theme });
  },
  setMatrixRainEnabled: (matrixRainEnabled) => {
    saveMatrixRainPreference(matrixRainEnabled);
    set({ matrixRainEnabled });
  },
  clearError: () => set({ lastError: null }),

  loadUnlockedTelemetry: async () => {
    if (!isTauriRuntime()) return;
    if (useAuthStore.getState().status !== "unlocked") return;

    try {
      const init = await skopraApi.getInitialState();
      useFeatureStore.getState().applyFeatures(init.features);
      const isEnabled = (id: Parameters<typeof useFeatureStore.getState>["length"] extends never ? never : FeatureStateDto["id"]) =>
        init.features.find((f) => f.id === id)?.enabled ?? false;

      set({
        initialized: true,
        tauriConnected: true,
        system: init.system,
        network: init.network,
        dns: init.dns,
        firewallStatus: init.firewallStatus,
        services: init.services,
        vpnSessions: init.vpnSessions,
        alerts: init.alerts,
        config: init.config,
        storage: init.storage,
        paused: init.paused,
        lastError: null,
      });

      const tasks: Promise<unknown>[] = [
        get().loadHistory(get().timeRangeHours),
        skopraApi.getNetworkEvents(24).then((networkEvents) => set({ networkEvents })),
        skopraApi.listOpenVpn3Profiles().then((openVpn3Profiles) => set({ openVpn3Profiles })),
        skopraApi
          .getNotificationStatus()
          .then((notificationStatus) => set({ notificationStatus })),
        get().fetchAuthorLicense(),
      ];
      if (isEnabled("firewallMonitor")) {
        tasks.push(
          get().fetchFirewallData({ hours: 24 }),
          get().queryFirewallExplorer({ query: get().firewallQuery, hours: get().firewallQueryHours })
        );
      }
      if (isEnabled("securityScanner")) {
        tasks.push(get().fetchSecurityOverview());
      }
      if (isEnabled("journalViewer")) {
        tasks.push(
          get().fetchJournalLogs({ sinceMinutes: 60 }),
          skopraApi
            .getJournalRetentionInfo()
            .then((journalRetention) => set({ journalRetention }))
        );
      }
      if (isEnabled("dnsDiagnostics")) {
        tasks.push(skopraApi.getDnsHistory(24).then((dnsHistory) => set({ dnsHistory })));
      }
      if (isEnabled("vpnManager")) {
        tasks.push(skopraApi.getVpnEvents(24).then((vpnEvents) => set({ vpnEvents })));
      }
      if (isEnabled("serviceMonitoring")) {
        tasks.push(get().fetchServicesData());
      }
      if (isEnabled("dockerLogs")) {
        tasks.push(get().fetchDockerData());
      }
      await Promise.allSettled(tasks);
    } catch (err) {
      set({
        initialized: true,
        lastError: extractCommandError(err).message,
      });
    }
  },

  bootstrap: async () => {
    useAuthStore.getState().registerLockCleanup(() => {
      useDockerLogStore.getState().clearAllOnLock();
      set({
        openVpn3AuthPrompt: null,
        dockerContainers: [],
      });
    });

    if (!isTauriRuntime()) {
      set({
        initialized: true,
        tauriConnected: false,
        lastError:
          "Desktop IPC inactive in standalone browser preview. Run Skopra desktop binary for live Linux telemetry.",
      });
      return () => {};
    }

    const unlistenAuth = await useAuthStore.getState().bootstrapAuth();
    if (useAuthStore.getState().status === "unlocked") {
      await get().loadUnlockedTelemetry();
    } else {
      set({ initialized: true, tauriConnected: true });
    }

    const unsubAuthStore = useAuthStore.subscribe((curr, prev) => {
      if (curr.status === "unlocked" && prev.status !== "unlocked") {
        void get().loadUnlockedTelemetry();
      }
    });

    const unlisteners = await Promise.all([
      skopraApi.onTelemetryEvent<SystemSnapshotBundle>("telemetry://system", (bundle) => {
        set((state) => {
          const pt: MetricHistoryPoint = {
            timestamp: bundle.metrics.timestamp,
            cpuUsagePct: bundle.metrics.cpuUsagePct,
            cpuTempCelsius: bundle.metrics.cpuTempCelsius,
            ramUsagePct: bundle.metrics.ramUsagePct,
            swapUsagePct: bundle.metrics.swapUsagePct,
            loadAvg1m: bundle.metrics.loadAvg1m,
            rxBytesPerSec: bundle.metrics.rxBytesPerSec,
            txBytesPerSec: bundle.metrics.txBytesPerSec,
            diskReadBytesPerSec: bundle.metrics.diskReadBytesPerSec,
            diskWriteBytesPerSec: bundle.metrics.diskWriteBytesPerSec,
          };
          const nextHistory = [...state.history, pt].slice(-MAX_LIVE_HISTORY);
          return { system: bundle, history: nextHistory };
        });
      }),
      skopraApi.onTelemetryEvent<NetworkSnapshot>("telemetry://network", (network) => {
        set({ network });
      }),
      skopraApi.onTelemetryEvent<NetworkEvent>("telemetry://network-event", (ev) => {
        set((state) => ({
          networkEvents: [ev, ...state.networkEvents].slice(0, 200),
        }));
      }),
      skopraApi.onTelemetryEvent<DnsDiagnosticReport>("telemetry://dns", (dns) => {
        set((state) => ({
          dns,
          dnsHistory: [dns, ...state.dnsHistory].slice(0, 100),
        }));
      }),
      skopraApi.onTelemetryEvent<FirewallEvent[]>("telemetry://firewall", (events) => {
        if (events.length === 0) return;
        set((state) => ({
          firewallEvents: [...events, ...state.firewallEvents].slice(0, MAX_FIREWALL_BUFFER),
        }));
      }),
      skopraApi.onTelemetryEvent<JournalEntry[]>("telemetry://journal", (batch) => {
        if (batch.length === 0) return;
        set((state) => ({
          journalEntries: [...batch, ...state.journalEntries].slice(0, MAX_JOURNAL_BUFFER),
        }));
      }),
      skopraApi.onTelemetryEvent<AlertRecord>("telemetry://alert", (alert) => {
        set((state) => {
          const idx = state.alerts.findIndex((a) => a.id === alert.id);
          const next = [...state.alerts];
          if (idx >= 0) {
            next[idx] = alert;
          } else {
            next.unshift(alert);
          }
          return { alerts: next.slice(0, 300) };
        });
      }),
      skopraApi.onTelemetryEvent<boolean>("telemetry://paused", (paused) => {
        set({ paused });
      }),
      skopraApi.onTelemetryEvent<OpenVpn3AuthPrompt>("telemetry://vpn-auth", (prompt) => {
        set({ openVpn3AuthPrompt: prompt });
        if (
          prompt.authKind === "connected" ||
          prompt.authKind === "disconnected" ||
          prompt.authKind === "failed"
        ) {
          void get().fetchOpenVpn3Profiles();
          if (useFeatureStore.getState().isEnabled("vpnManager")) {
            void get().fetchVpnData();
          }
        }
      }),
      skopraApi.onTelemetryEvent<FeatureStateDto[]>("telemetry://features", (features) => {
        useFeatureStore.getState().applyFeatures(features);
      }),
      skopraApi.onTelemetryEvent<VpnSessionInfo[]>("telemetry://vpn-state", (vpnSessions) => {
        set({ vpnSessions });
      }),
      skopraApi.onTelemetryEvent<ServiceSnapshot[]>("telemetry://service", (services) => {
        set({ services });
      }),
      skopraApi.onTelemetryEvent<ScanProgressPayload>("telemetry://scan-progress", (scanProgress) => {
        set({ scanProgress, scanBusy: scanProgress.active });
      }),
      skopraApi.onTelemetryEvent<ScanRunRecord>("telemetry://scan-completed", () => {
        set({ scanBusy: false });
        void get().fetchSecurityOverview();
      }),
      skopraApi.onTelemetryEvent<DockerContainerInfo[]>(
        "telemetry://docker-containers",
        (dockerContainers) => {
          set({ dockerContainers });
        }
      ),
      skopraApi.onTelemetryEvent<DockerLogBatch>("telemetry://docker-log", (batch) => {
        useDockerLogStore.getState().appendBatch(batch);
      }),
      skopraApi.onTelemetryEvent<DockerEventRecord>("telemetry://docker-event", (ev) => {
        set((state) => ({
          dockerEvents: [ev, ...state.dockerEvents].slice(0, 200),
        }));
      }),
      skopraApi.onTelemetryEvent<UiToastPayload>("telemetry://toast", (toast) => {
        get().pushToast(toast);
      }),
      skopraApi.onTelemetryEvent<UiNavigatePayload>("telemetry://navigate", (nav) => {
        get().navigateTarget(nav.route, nav.param);
      }),
    ]);

    return () => {
      unlistenAuth();
      unsubAuthStore();
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  },

  loadHistory: async (hours) => {
    if (!isTauriRuntime()) return;
    try {
      const history = await skopraApi.getMetricHistory(hours);
      set({ history });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  refreshAll: async () => {
    if (!isTauriRuntime()) return;
    try {
      await skopraApi.refreshAll();
      const [storage, fwStatus, alerts] = await Promise.all([
        skopraApi.getStorageStats(),
        skopraApi.getFirewallStatus(),
        skopraApi.getAlerts(),
      ]);
      set({ storage, firewallStatus: fwStatus, alerts, lastError: null });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  togglePaused: async (paused) => {
    if (!isTauriRuntime()) return;
    try {
      const next = await skopraApi.toggleCollectionPaused(paused);
      set({ paused: next });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  runDnsDiagnostics: async () => {
    if (!isTauriRuntime()) return;
    try {
      const dns = await skopraApi.runDnsDiagnostics();
      set((state) => ({
        dns,
        dnsHistory: [dns, ...state.dnsHistory].slice(0, 100),
        lastError: null,
      }));
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  fetchFirewallData: async (filters) => {
    if (!isTauriRuntime()) return;
    try {
      const hours = filters?.hours ?? 24;
      const [events, summaries, status] = await Promise.all([
        skopraApi.getFirewallEvents({ ...filters, hours, limit: 300 }),
        skopraApi.getFirewallIpSummaries(hours),
        skopraApi.getFirewallStatus(),
      ]);
      set({
        firewallEvents: events,
        firewallIpSummaries: summaries,
        firewallStatus: status,
      });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  setFirewallQuery: (firewallQuery) => set({ firewallQuery }),
  setFirewallQueryHours: (firewallQueryHours) => set({ firewallQueryHours }),

  queryFirewallExplorer: async (opts) => {
    const query = opts?.query ?? get().firewallQuery;
    const hours = opts?.hours ?? get().firewallQueryHours;
    if (!isTauriRuntime()) return null;
    set({ firewallQueryLoading: true });
    try {
      const res = await skopraApi.queryFirewallLogs({
        query,
        hours,
        from: opts?.from,
        to: opts?.to,
        limit: opts?.limit ?? 300,
      });
      set({
        firewallQuery: query,
        firewallQueryHours: hours,
        firewallQueryResult: res,
        firewallQueryLoading: false,
      });
      return res;
    } catch (err) {
      set({ firewallQueryLoading: false, lastError: extractCommandError(err).message });
      return null;
    }
  },

  exportFirewallLogs: async (params) => {
    return skopraApi.exportFirewallLogs(params);
  },

  openIpLookup: async (ip, forceRefresh) => {
    const clean = ip.trim();
    if (!clean) return null;
    set({ ipLookupTarget: clean, ipLookupLoading: true, ipLookupError: null });
    if (!isTauriRuntime()) {
      set({ ipLookupLoading: false, ipLookupError: "IP lookup requires Tauri desktop runtime." });
      return null;
    }
    try {
      const rec = await skopraApi.lookupIpInfo(clean, forceRefresh);
      set({ ipLookupResult: rec, ipLookupLoading: false, ipLookupError: null });
      return rec;
    } catch (err) {
      set({ ipLookupLoading: false, ipLookupError: extractCommandError(err).message });
      return null;
    }
  },

  closeIpLookup: () =>
    set({ ipLookupTarget: null, ipLookupResult: null, ipLookupLoading: false, ipLookupError: null }),

  fetchSecurityOverview: async () => {
    if (!isTauriRuntime() || !useFeatureStore.getState().isEnabled("securityScanner")) return;
    try {
      const securityOverview = await skopraApi.getSecurityOverview();
      set({ securityOverview });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  triggerSecurityScan: async (mode = "full") => {
    if (!isTauriRuntime()) return null;
    set({ scanBusy: true, lastError: null });
    try {
      const run = await skopraApi.runSecurityScan(mode);
      set({ scanBusy: false });
      await get().fetchSecurityOverview();
      return run;
    } catch (err) {
      set({ scanBusy: false, lastError: extractCommandError(err).message });
      return null;
    }
  },

  cancelSecurityScan: async () => {
    if (!isTauriRuntime()) return;
    try {
      await skopraApi.cancelSecurityScan();
      set({ scanBusy: false });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  quarantineAvFinding: async (findingId, confirmed) => {
    if (!isTauriRuntime()) return;
    await skopraApi.quarantineAvFinding(findingId, confirmed);
    await get().fetchSecurityOverview();
  },

  applyCveFix: async (packageName, confirmed) => {
    const out = await skopraApi.applyCveFix(packageName, confirmed);
    await get().fetchSecurityOverview();
    return out;
  },

  fetchAuthorLicense: async () => {
    if (!isTauriRuntime()) return;
    try {
      const authorLicense = await skopraApi.getAuthorLicense();
      set({ authorLicense });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  fetchJournalLogs: async (filters) => {
    if (!isTauriRuntime()) return;
    try {
      const entries = await skopraApi.queryJournalLogs({
        ...filters,
        limit: 300,
      });
      set({ journalEntries: entries });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  acknowledgeAlert: async (id) => {
    if (!isTauriRuntime()) return;
    try {
      const updated = await skopraApi.acknowledgeAlert(id);
      set((state) => ({
        alerts: state.alerts.map((a) => (a.id === id ? updated : a)),
      }));
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  resolveAlert: async (id) => {
    if (!isTauriRuntime()) return;
    try {
      const updated = await skopraApi.resolveAlert(id);
      set((state) => ({
        alerts: state.alerts.map((a) => (a.id === id ? updated : a)),
      }));
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  sendTestNotification: async (category) => {
    if (!isTauriRuntime()) return null;
    try {
      const outcome = await skopraApi.sendTestNotification(category);
      set({
        lastNotificationTest: outcome,
        notificationStatus: outcome.capabilities,
      });
      return outcome;
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
      return null;
    }
  },

  fetchNotificationStatus: async () => {
    if (!isTauriRuntime()) return;
    try {
      const notificationStatus = await skopraApi.getNotificationStatus();
      set({ notificationStatus });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  muteNotifications: async (untilHours) => {
    if (!isTauriRuntime()) return;
    try {
      const notificationStatus = await skopraApi.muteNotifications(untilHours);
      set({ notificationStatus });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  snoozeNotifications: async (fingerprint, minutes) => {
    if (!isTauriRuntime()) return;
    try {
      await skopraApi.snoozeNotifications(fingerprint, minutes);
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  updateConfig: async (cfg, confirmed) => {
    if (!isTauriRuntime()) return;
    const saved = await skopraApi.updateConfig(cfg, confirmed);
    set({ config: saved, lastError: null });
  },

  dismissNewFeaturesNotice: async () => {
    if (!isTauriRuntime()) {
      set((s) => (s.config ? { config: { ...s.config, newFeaturesNoticeSeen: true } } : {}));
      return;
    }
    await skopraApi.dismissNewFeaturesNotice();
    set((s) => (s.config ? { config: { ...s.config, newFeaturesNoticeSeen: true } } : {}));
  },

  runRetentionCleanup: async () => {
    if (!isTauriRuntime()) return;
    try {
      const storage = await skopraApi.runRetentionCleanup();
      set({ storage, lastError: null });
    } catch (err) {
      set({ lastError: String(err) });
    }
  },

  fetchOpenVpn3Profiles: async () => {
    if (!isTauriRuntime()) return;
    try {
      const openVpn3Profiles = await skopraApi.listOpenVpn3Profiles();
      set({ openVpn3Profiles });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  fetchVpnData: async () => {
    if (!isTauriRuntime() || !useFeatureStore.getState().isEnabled("vpnManager")) return;
    try {
      const [vpnSessions, vpnEvents] = await Promise.all([
        skopraApi.getVpnSessions(),
        skopraApi.getVpnEvents(24),
      ]);
      set({ vpnSessions, vpnEvents });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  cancelVpnConnect: async (name) => {
    await skopraApi.cancelVpnConnect(name);
    await get().fetchVpnData();
  },

  fetchVpnOAuthUrl: async (name) => {
    return skopraApi.getVpnOAuthUrl(name);
  },

  fetchServicesData: async () => {
    if (!isTauriRuntime() || !useFeatureStore.getState().isEnabled("serviceMonitoring")) return;
    try {
      const [services, serviceCandidates] = await Promise.all([
        skopraApi.getServiceSnapshots(),
        skopraApi.discoverServices(),
      ]);
      set({ services, serviceCandidates });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  fetchServiceDetail: async (unit, hours = 6) => {
    if (!isTauriRuntime()) return;
    try {
      const serviceDetail = await skopraApi.getServiceDetail(unit, hours);
      set({ serviceDetail, selectedServiceUnit: unit });
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  saveServiceTarget: async (unit) => {
    const targets = await skopraApi.saveServiceTarget(unit);
    set((s) => (s.config ? { config: { ...s.config, serviceTargets: targets } } : {}));
    await get().fetchServicesData();
  },

  deleteServiceTarget: async (unit) => {
    const targets = await skopraApi.deleteServiceTarget(unit);
    set((s) => (s.config ? { config: { ...s.config, serviceTargets: targets } } : {}));
    await get().fetchServicesData();
  },

  fetchDockerData: async () => {
    if (!isTauriRuntime() || !useFeatureStore.getState().isEnabled("dockerLogs")) return;
    try {
      const dockerStatus = await skopraApi.getDockerStatus();
      if (dockerStatus.state === "ok") {
        const [dockerContainers, dockerEvents] = await Promise.all([
          skopraApi.listDockerContainers(),
          skopraApi.getDockerEvents(24),
        ]);
        set({ dockerStatus, dockerContainers, dockerEvents });
      } else {
        set({ dockerStatus, dockerContainers: [] });
      }
    } catch (err) {
      set({ lastError: extractCommandError(err).message });
    }
  },

  importOpenVpn3Profile: async (name, ovpnContent, overwrite, confirmed) => {
    const profile = await skopraApi.importOpenVpn3Profile({
      name,
      ovpnContent,
      overwrite,
      confirmed,
    });
    await get().fetchOpenVpn3Profiles();
    return profile;
  },

  connectOpenVpn3Profile: async (name, openBrowser, confirmed) => {
    const prompt = await skopraApi.connectOpenVpn3Profile({
      name,
      openBrowser,
      confirmed,
    });
    set({ openVpn3AuthPrompt: prompt });
    await get().fetchOpenVpn3Profiles();
    return prompt;
  },

  disconnectOpenVpn3Profile: async (name, confirmed) => {
    await skopraApi.disconnectOpenVpn3Profile(name, confirmed);
    await get().fetchOpenVpn3Profiles();
  },

  removeOpenVpn3Profile: async (name, confirmed) => {
    await skopraApi.removeOpenVpn3Profile(name, confirmed);
    await get().fetchOpenVpn3Profiles();
  },

  openVpnOAuthUrl: async (url) => {
    await skopraApi.openVpnOAuthUrl(url);
  },

  clearVpnAuthPrompt: () => set({ openVpn3AuthPrompt: null }),
}));
