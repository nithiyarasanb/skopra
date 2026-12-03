import { StatusBadge, type BadgeLevel } from "@/components/shared/StatusBadge";
import { formatMetricValue } from "../formatMetricValue";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function StatPanel({ panel, series }: PanelRendererProps) {
  const first = series[0];
  const points = first?.points ?? [];
  const latest = points[points.length - 1]?.value;
  const previous = points.length > 1 ? points[points.length - 2]?.value : undefined;
  const delta = latest != null && previous != null ? latest - previous : null;

  let tone: BadgeLevel = "ok";
  if (latest != null) {
    for (const t of panel.thresholds) {
      if (latest >= t.value && t.tone === "crit") tone = "critical";
      else if (latest >= t.value && t.tone === "warn" && tone !== "critical") tone = "warning";
    }
  } else {
    tone = "muted";
  }

  return (
    <div className="flex h-full flex-col justify-between gap-2 p-1">
      <div className="flex items-baseline justify-between gap-2">
        <span className="font-mono text-2xl font-bold tracking-tight text-[var(--text-primary)] tabular-nums">
          {formatMetricValue(latest, panel.unit)}
        </span>
        <StatusBadge
          level={tone}
          label={tone === "critical" ? "CRIT" : tone === "warning" ? "WARN" : tone === "ok" ? "OK" : "NO DATA"}
        />
      </div>
      <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
        <span className="truncate">{first?.label ?? "—"}</span>
        {delta != null && (
          <span className="font-mono tabular-nums">
            {delta >= 0 ? "+" : ""}
            {delta.toFixed(1)}
          </span>
        )}
      </div>
    </div>
  );
}
