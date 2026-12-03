import { Pencil, Trash2 } from "lucide-react";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useFeatureStore } from "@/store/useFeatureStore";
import type {
  FeatureId,
  MetricCatalogEntry,
  MetricSeriesResult,
  PanelDef,
} from "@/types/telemetry";
import { PANEL_REGISTRY } from "./panelRegistry";

function inferRequiredFeature(
  panel: PanelDef,
  catalog: MetricCatalogEntry[]
): FeatureId | null {
  for (const q of panel.queries) {
    const entry = catalog.find((c) => c.name === q.metric);
    if (entry?.sourceFeature) {
      return entry.sourceFeature as FeatureId;
    }
    if (q.metric.startsWith("service_")) return "serviceMonitoring";
    if (q.metric.startsWith("docker_")) return "dockerLogs";
    if (q.metric.startsWith("firewall_")) return "firewallMonitor";
    if (q.metric.startsWith("dns_")) return "dnsDiagnostics";
    if (q.metric.startsWith("vpn_")) return "vpnManager";
  }
  return null;
}

export function Panel({
  panel,
  series,
  catalog,
  editable,
  onEdit,
  onDelete,
}: {
  panel: PanelDef;
  series: MetricSeriesResult[];
  catalog: MetricCatalogEntry[];
  editable: boolean;
  onEdit: (panel: PanelDef) => void;
  onDelete: (id: string) => void;
}) {
  const Renderer = PANEL_REGISTRY[panel.panelType] ?? PANEL_REGISTRY["time-series"];
  const reqFeature = inferRequiredFeature(panel, catalog);
  const featureEnabled = useFeatureStore((s) =>
    reqFeature ? s.features.find((f) => f.id === reqFeature)?.enabled ?? false : true
  );

  const colSpanClass =
    panel.w >= 12
      ? "xl:col-span-12"
      : panel.w >= 8
        ? "xl:col-span-8"
        : panel.w >= 6
          ? "xl:col-span-6"
          : panel.w >= 4
            ? "xl:col-span-4"
            : "xl:col-span-3";

  return (
    <Card
      className={`col-span-12 ${colSpanClass} border-[var(--panel-border)] bg-[var(--panel-bg)]`}
      data-testid={`dashboard-panel-${panel.id}`}
    >
      <CardHeader className="pb-2">
        <CardTitle className="truncate text-xs font-semibold">{panel.title}</CardTitle>
        {editable && (
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => onEdit(panel)}
              aria-label={`Edit panel ${panel.title}`}
              className="rounded p-1 text-[var(--text-secondary)] hover:bg-[var(--card-hover)] hover:text-[var(--text-primary)]"
            >
              <Pencil className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onDelete(panel.id)}
              aria-label={`Remove panel ${panel.title}`}
              className="rounded p-1 text-[var(--crit)] hover:bg-[var(--crit-soft)]"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </CardHeader>
      <CardContent>
        {!featureEnabled && reqFeature ? (
          <FeatureGate feature={reqFeature} compact>
            <Renderer panel={panel} series={series} />
          </FeatureGate>
        ) : (
          <Renderer panel={panel} series={series} />
        )}
      </CardContent>
    </Card>
  );
}
