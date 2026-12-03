import type {
  MetricCatalogEntry,
  MetricSeriesResult,
  PanelDef,
} from "@/types/telemetry";
import { Panel } from "./Panel";

export function DashboardGrid({
  panels,
  panelResults,
  catalog,
  editable,
  onEditPanel,
  onDeletePanel,
}: {
  panels: PanelDef[];
  panelResults: Record<string, MetricSeriesResult[]>;
  catalog: MetricCatalogEntry[];
  editable: boolean;
  onEditPanel: (panel: PanelDef) => void;
  onDeletePanel: (panelId: string) => void;
}) {
  if (panels.length === 0) {
    return (
      <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--card)] p-8 text-center text-xs text-[var(--text-secondary)]">
        This dashboard has no panels yet. Click <strong>Add panel</strong> to configure a query.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-12 gap-4" data-testid="dashboard-grid">
      {panels.map((panel) => (
        <Panel
          key={panel.id}
          panel={panel}
          series={panelResults[panel.id] ?? []}
          catalog={catalog}
          editable={editable}
          onEdit={onEditPanel}
          onDelete={onDeletePanel}
        />
      ))}
    </div>
  );
}
