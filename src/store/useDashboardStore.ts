import { create } from "zustand";
import { isTauriRuntime, sentinelApi } from "@/lib/tauri";
import type {
  DashboardDef,
  MetricCatalogEntry,
  MetricSeriesResult,
  PanelDef,
} from "@/types/telemetry";

export type TimeRangePreset = "15m" | "1h" | "6h" | "24h" | "7d" | "custom";

export interface DashboardTimeRange {
  preset: TimeRangePreset;
  customFrom?: string;
  customTo?: string;
}

export interface DashboardVariables {
  host: string;
  service: string;
  iface: string;
  target: string;
}

export function resolveTimeWindow(range: DashboardTimeRange): {
  from: string;
  to: string;
  stepSecs: number;
} {
  const now = new Date();
  if (range.preset === "custom" && range.customFrom && range.customTo) {
    const fromDate = new Date(range.customFrom);
    const toDate = new Date(range.customTo);
    const spanSecs = Math.max(60, Math.floor((toDate.getTime() - fromDate.getTime()) / 1000));
    return {
      from: fromDate.toISOString(),
      to: toDate.toISOString(),
      stepSecs: Math.max(5, Math.ceil(spanSecs / 240)),
    };
  }

  const minsMap: Record<Exclude<TimeRangePreset, "custom">, number> = {
    "15m": 15,
    "1h": 60,
    "6h": 360,
    "24h": 1440,
    "7d": 10080,
  };
  const mins = minsMap[range.preset === "custom" ? "1h" : range.preset];
  const from = new Date(now.getTime() - mins * 60_000);
  const stepSecs = Math.max(5, Math.ceil((mins * 60) / 240));
  return {
    from: from.toISOString(),
    to: now.toISOString(),
    stepSecs,
  };
}

export function substituteQueryVariables(
  labels: Record<string, string>,
  vars: DashboardVariables
): Record<string, string> {
  const out: Record<string, string> = {};
  const map: Record<string, string> = {
    $host: vars.host,
    $service: vars.service,
    $iface: vars.iface,
    $target: vars.target,
  };
  for (const [k, v] of Object.entries(labels)) {
    const replaced = map[v] ?? v;
    if (replaced && replaced !== "*" && replaced !== "all") {
      out[k] = replaced;
    }
  }
  return out;
}

interface DashboardStoreState {
  catalog: MetricCatalogEntry[];
  dashboards: DashboardDef[];
  activeDashboardId: string;
  timeRange: DashboardTimeRange;
  refreshIntervalSecs: number;
  variables: DashboardVariables;
  panelResults: Record<string, MetricSeriesResult[]>;
  loading: boolean;
  error: string | null;
  loadAll: () => Promise<void>;
  setActiveDashboardId: (id: string) => void;
  setTimeRange: (range: DashboardTimeRange) => void;
  setRefreshIntervalSecs: (secs: number) => void;
  setVariable: (key: keyof DashboardVariables, value: string) => void;
  runQueriesForDashboard: (dashboard?: DashboardDef) => Promise<void>;
  saveDashboard: (dashboard: DashboardDef) => Promise<DashboardDef>;
  duplicateDashboard: (sourceId: string, newTitle: string) => Promise<DashboardDef>;
  deleteDashboard: (id: string, confirmed: boolean) => Promise<void>;
}

export const useDashboardStore = create<DashboardStoreState>((set, get) => ({
  catalog: [],
  dashboards: [],
  activeDashboardId: "host-overview",
  timeRange: { preset: "1h" },
  refreshIntervalSecs: 10,
  variables: {
    host: "localhost",
    service: "*",
    iface: "*",
    target: "*",
  },
  panelResults: {},
  loading: false,
  error: null,

  loadAll: async () => {
    if (!isTauriRuntime()) return;
    set({ loading: true, error: null });
    try {
      const [catalog, dashboards] = await Promise.all([
        sentinelApi.getMetricCatalog(),
        sentinelApi.listDashboards(),
      ]);
      const hostHint = catalog.find((c) => c.knownLabels.host?.length)?.knownLabels.host?.[0];
      const activeId =
        dashboards.some((d) => d.id === get().activeDashboardId)
          ? get().activeDashboardId
          : dashboards[0]?.id ?? "host-overview";

      set((s) => ({
        catalog,
        dashboards,
        activeDashboardId: activeId,
        loading: false,
        variables: hostHint ? { ...s.variables, host: hostHint } : s.variables,
      }));
      const active = dashboards.find((d) => d.id === activeId);
      if (active) {
        await get().runQueriesForDashboard(active);
      }
    } catch (err) {
      set({
        loading: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  setActiveDashboardId: (id) => {
    set({ activeDashboardId: id });
    const dash = get().dashboards.find((d) => d.id === id);
    if (dash) {
      void get().runQueriesForDashboard(dash);
    }
  },

  setTimeRange: (timeRange) => {
    set({ timeRange });
    void get().runQueriesForDashboard();
  },

  setRefreshIntervalSecs: (refreshIntervalSecs) => set({ refreshIntervalSecs }),

  setVariable: (key, value) => {
    set((s) => ({ variables: { ...s.variables, [key]: value } }));
    void get().runQueriesForDashboard();
  },

  runQueriesForDashboard: async (explicit) => {
    if (!isTauriRuntime()) return;
    const targetDash =
      explicit ?? get().dashboards.find((d) => d.id === get().activeDashboardId);
    if (!targetDash) return;

    const { from, to, stepSecs } = resolveTimeWindow(get().timeRange);
    const vars = get().variables;

    const entries = await Promise.allSettled(
      targetDash.panels.map(async (panel: PanelDef) => {
        if (panel.queries.length === 0) return [panel.id, []] as const;
        const series = await sentinelApi.queryMetrics({
          from,
          to,
          stepSecs,
          series: panel.queries.slice(0, 20).map((q) => ({
            ...q,
            labels: substituteQueryVariables(q.labels ?? {}, vars),
          })),
        });
        return [panel.id, series] as const;
      })
    );

    const nextResults: Record<string, MetricSeriesResult[]> = { ...get().panelResults };
    for (const r of entries) {
      if (r.status === "fulfilled") {
        nextResults[r.value[0]] = [...r.value[1]];
      }
    }
    set({ panelResults: nextResults });
  },

  saveDashboard: async (dashboard) => {
    const saved = await sentinelApi.saveDashboard(dashboard);
    set((s) => ({
      dashboards: s.dashboards.some((d) => d.id === saved.id)
        ? s.dashboards.map((d) => (d.id === saved.id ? saved : d))
        : [...s.dashboards, saved],
      activeDashboardId: saved.id,
    }));
    await get().runQueriesForDashboard(saved);
    return saved;
  },

  duplicateDashboard: async (sourceId, newTitle) => {
    const copy = await sentinelApi.duplicateDashboard(sourceId, newTitle);
    set((s) => ({
      dashboards: [...s.dashboards, copy],
      activeDashboardId: copy.id,
    }));
    await get().runQueriesForDashboard(copy);
    return copy;
  },

  deleteDashboard: async (id, confirmed) => {
    await sentinelApi.deleteDashboard(id, confirmed);
    set((s) => {
      const remaining = s.dashboards.filter((d) => d.id !== id);
      return {
        dashboards: remaining,
        activeDashboardId:
          s.activeDashboardId === id ? remaining[0]?.id ?? "host-overview" : s.activeDashboardId,
      };
    });
  },
}));
