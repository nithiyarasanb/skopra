import { StatusBadge } from "@/components/shared/StatusBadge";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function StateTimelinePanel({ series }: PanelRendererProps) {
  if (series.length === 0 || series.every((s) => s.points.length === 0)) {
    return (
      <div className="flex h-36 items-center justify-center text-xs text-[var(--text-secondary)]">
        No service or container state samples yet.
      </div>
    );
  }

  return (
    <div className="space-y-2.5 text-xs">
      {series.map((s) => {
        const samples = s.points.slice(-32);
        const latest = samples[samples.length - 1];
        const up = (latest?.value ?? 0) >= 0.5;
        return (
          <div key={s.label + s.metric} className="space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-medium text-[var(--text-primary)] truncate">
                {s.label || s.metric}
              </span>
              <StatusBadge
                level={up ? "ok" : "critical"}
                label={latest?.label || (up ? "ACTIVE" : "DOWN")}
              />
            </div>
            <div className="flex h-3.5 w-full gap-0.5 overflow-hidden rounded border border-[var(--border)] bg-[var(--bg)] p-0.5">
              {samples.map((pt, idx) => {
                const label = (pt.label ?? "").toLowerCase();
                const isDegraded =
                  label.includes("reloading") || label.includes("activating") || label.includes("starting");
                const colorClass =
                  pt.value >= 0.5
                    ? isDegraded
                      ? "bg-[var(--warn)]"
                      : "bg-[var(--ok)]"
                    : "bg-[var(--crit)]";
                return (
                  <div
                    key={`${pt.timestamp}-${idx}`}
                    className={`h-full flex-1 rounded-sm ${colorClass}`}
                    title={`${pt.timestamp}: ${pt.label ?? (pt.value >= 0.5 ? "up" : "down")}`}
                  />
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}
