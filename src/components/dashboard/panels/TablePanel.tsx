import { formatMetricValue } from "../formatMetricValue";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function TablePanel({ panel, series }: PanelRendererProps) {
  if (series.length === 0) {
    return (
      <div className="py-6 text-center text-xs text-[var(--text-secondary)]">
        No series matched.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto text-xs">
      <table className="w-full border-collapse">
        <thead>
          <tr className="border-b border-[var(--border)] text-left text-[11px] text-[var(--text-secondary)]">
            <th className="py-1.5 pr-3 font-medium">Series</th>
            <th className="py-1.5 pr-3 font-medium text-right">Latest</th>
            <th className="py-1.5 pr-3 font-medium text-right">Min</th>
            <th className="py-1.5 pr-3 font-medium text-right">Avg</th>
            <th className="py-1.5 font-medium text-right">Max</th>
          </tr>
        </thead>
        <tbody>
          {series.map((s) => {
            const vals = s.points.map((pt) => pt.value);
            const latest = vals[vals.length - 1];
            const min = vals.length ? Math.min(...vals) : undefined;
            const max = vals.length ? Math.max(...vals) : undefined;
            const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : undefined;
            const unit = s.unit || panel.unit;
            return (
              <tr key={s.label + s.metric} className="border-b border-[var(--border)] last:border-0">
                <td className="py-1.5 pr-3 font-mono text-[var(--text-primary)]">{s.label || s.metric}</td>
                <td className="py-1.5 pr-3 text-right font-mono tabular-nums text-[var(--accent)]">
                  {formatMetricValue(latest, unit)}
                </td>
                <td className="py-1.5 pr-3 text-right font-mono tabular-nums text-[var(--text-secondary)]">
                  {formatMetricValue(min, unit)}
                </td>
                <td className="py-1.5 pr-3 text-right font-mono tabular-nums text-[var(--text-secondary)]">
                  {formatMetricValue(avg, unit)}
                </td>
                <td className="py-1.5 text-right font-mono tabular-nums text-[var(--text-secondary)]">
                  {formatMetricValue(max, unit)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
