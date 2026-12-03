import { create } from "zustand";
import { isTauriRuntime, skopraApi } from "@/lib/tauri";
import type { FeatureId, FeatureStateDto } from "@/types/telemetry";

export const DEFAULT_FEATURES: FeatureStateDto[] = [
  {
    id: "firewallMonitor",
    label: "Firewall monitor",
    description: "UFW / netfilter events, IP grouping, and blocking burst alerts",
    defaultEnabled: true,
    enabled: true,
    requires: "Read permission on /var/log/ufw.log (e.g. 'adm' group)",
    resourceNote: "Low: incremental file tail every 3s",
  },
  {
    id: "dnsDiagnostics",
    label: "DNS diagnostics",
    description: "RFC 1035 DNS resolution probes and VPN DNS shift analysis",
    defaultEnabled: true,
    enabled: true,
    requires: null,
    resourceNote: "Negligible: periodic UDP probes every 30s",
  },
  {
    id: "journalViewer",
    label: "Journal logs",
    description: "Cursor-based systemd-journald streaming, correlation, and export",
    defaultEnabled: true,
    enabled: true,
    requires: "Read access to journal ('systemd-journal' group)",
    resourceNote: "Low: streams recent cursor batches without storing logs",
  },
  {
    id: "vpnManager",
    label: "VPN manager",
    description: "OpenVPN3 Connect, Disconnect, Cancel controls and VPN action history",
    defaultEnabled: false,
    enabled: false,
    requires: "OpenVPN3 session D-Bus service",
    resourceNote: "Negligible: D-Bus status watcher active only while enabled",
  },
  {
    id: "serviceMonitoring",
    label: "Important server services",
    description: "Auto-monitors critical Linux daemons (SSH, NetworkManager, UFW, Docker, DBs, ClamAV) with cgroup v2 telemetry",
    defaultEnabled: true,
    enabled: true,
    requires: "systemd D-Bus & cgroup v2 accounting",
    resourceNote: "Low: polls configured systemd watchlist every 5s",
  },
  {
    id: "securityScanner",
    label: "Antivirus & CVE scanner",
    description: "Scheduled ClamAV + native heuristic malware scanning, quarantine vault, and CVE fix recommendations",
    defaultEnabled: true,
    enabled: true,
    requires: "Optional ClamAV (`clamscan`/`freshclam`); native scanner + apt/OSV works out of the box",
    resourceNote: "Runs bounded scheduled scans (default daily) and lightweight package audits",
  },
  {
    id: "dashboards",
    label: "Dashboards",
    description: "Grafana-style panel grid, metric catalog, variables, and query_metrics UI",
    defaultEnabled: false,
    enabled: false,
    requires: null,
    resourceNote: "Zero background collector overhead; queries SQLite on open",
  },
  {
    id: "dockerLogs",
    label: "Docker logs",
    description: "Read-only container list, health metrics, events, and live filtered log streams",
    defaultEnabled: false,
    enabled: false,
    requires: "Read access to Docker Unix socket (docker group or rootless)",
    resourceNote: "Low-medium when streaming logs (capped at 3 concurrent streams)",
  },
];

interface FeatureStoreState {
  features: FeatureStateDto[];
  busyFeature: FeatureId | null;
  lastError: string | null;
  applyFeatures: (features: FeatureStateDto[]) => void;
  loadFeatures: () => Promise<FeatureStateDto[]>;
  setFeature: (featureId: FeatureId, enabled: boolean, confirmed: boolean) => Promise<void>;
  deleteFeatureData: (featureId: FeatureId, confirmed: boolean) => Promise<number>;
  isEnabled: (featureId: FeatureId) => boolean;
}

export const useFeatureStore = create<FeatureStoreState>((set, get) => ({
  features: DEFAULT_FEATURES,
  busyFeature: null,
  lastError: null,

  applyFeatures: (features) => {
    if (Array.isArray(features) && features.length > 0) {
      set({ features, lastError: null });
    }
  },

  loadFeatures: async () => {
    if (!isTauriRuntime()) return get().features;
    const features = await skopraApi.getFeatures();
    set({ features, lastError: null });
    return features;
  },

  setFeature: async (featureId, enabled, confirmed) => {
    set({ busyFeature: featureId, lastError: null });
    try {
      if (!isTauriRuntime()) {
        const next = get().features.map((f) => (f.id === featureId ? { ...f, enabled } : f));
        set({ features: next, busyFeature: null });
        return;
      }
      const next = await skopraApi.setFeature(featureId, enabled, confirmed);
      set({ features: next, busyFeature: null });
    } catch (err) {
      set({
        busyFeature: null,
        lastError: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }
  },

  deleteFeatureData: async (featureId, confirmed) => {
    set({ busyFeature: featureId, lastError: null });
    try {
      if (!isTauriRuntime()) {
        set({ busyFeature: null });
        return 0;
      }
      const deleted = await skopraApi.deleteFeatureData(featureId, confirmed);
      set({ busyFeature: null });
      return deleted;
    } catch (err) {
      set({
        busyFeature: null,
        lastError: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }
  },

  isEnabled: (featureId) => {
    return get().features.find((f) => f.id === featureId)?.enabled ?? false;
  },
}));

export function useFeature(featureId: FeatureId): boolean {
  return useFeatureStore((s) => s.features.find((f) => f.id === featureId)?.enabled ?? false);
}
