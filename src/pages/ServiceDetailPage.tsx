import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { EChartBox } from "@/components/charts/EChartBox";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { readComputedChartPalette } from "@/lib/themes";
import { formatBytes, formatBytesPerSec, formatDuration, formatTimestamp } from "@/lib/utils";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { ServiceDetail } from "@/types/telemetry";

export function ServiceDetailPage({
  detail,
  onBack,
  onRefresh,
}: {
  detail: ServiceDetail;
  onBack: () => void;
  onRefresh: () => void;
}) {
  const theme = useSentinelStore((s) => s.theme);
  const { snapshot, history, journalLines } = detail;

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        backgroundColor: p.panelBg,
        borderColor: p.panelBorder,
        textStyle: { color: p.textPrimary, fontSize: 11 },
      },
      legend: {
        top: 0,
        right: 8,
        textStyle: { color: p.textSecondary, fontSize: 10 },
        data: ["CPU %", "Memory (MiB)"],
      },
      grid: { left: 44, right: 48, top: 28, bottom: 24 },
      xAxis: {
        type: "category",
        data: history.map((h) => formatTimestamp(h.timestamp)),
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: [
        {
          type: "value",
          name: "CPU%",
          splitLine: { lineStyle: { color: p.border, type: "dashed" } },
          axisLabel: { color: p.textSecondary, fontSize: 10 },
        },
        {
          type: "value",
          name: "MiB",
          splitLine: { show: false },
          axisLabel: { color: p.textSecondary, fontSize: 10 },
        },
      ],
      series: [
        {
          name: "CPU %",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          data: history.map((h) => Number((h.cpuPercent ?? 0).toFixed(2))),
          lineStyle: { width: 2, color: p.series[0] },
        },
        {
          name: "Memory (MiB)",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          yAxisIndex: 1,
          data: history.map((h) => Number((((h.memoryBytes ?? 0) / (1024 * 1024))).toFixed(1))),
          lineStyle: { width: 2, color: p.series[1] },
        },
      ],
    };
  }, [history, theme]);

  const badgeLevel =
    snapshot.activeState === "active"
      ? "ok"
      : snapshot.activeState === "failed"
        ? "critical"
        : "warning";

  return (
    <div className="space-y-4" data-testid="service-detail-view">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={onBack}>
            <ArrowLeft className="h-3.5 w-3.5" />
            All Services
          </Button>
          <div>
            <h2 className="font-mono text-sm font-semibold text-[var(--text-primary)]">
              {snapshot.unit}
            </h2>
            <p className="text-[11px] text-[var(--text-secondary)]">
              cgroup v2 accounting: {snapshot.cgroupAccounting ? "enabled" : "unavailable"} ·
              restarts: {snapshot.restarts} · uptime:{" "}
              {snapshot.uptimeSecs != null ? formatDuration(snapshot.uptimeSecs) : "—"}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge level={badgeLevel} label={`${snapshot.activeState} (${snapshot.subState})`} />
          <Button size="sm" variant="outline" onClick={onRefresh}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
        <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] p-3">
          <div className="text-[11px] text-[var(--text-secondary)]">CPU</div>
          <div className="mt-1 font-mono text-lg font-bold text-[var(--text-primary)]">
            {snapshot.cpuPercent != null ? `${snapshot.cpuPercent.toFixed(1)}%` : "—"}
          </div>
        </div>
        <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] p-3">
          <div className="text-[11px] text-[var(--text-secondary)]">Memory</div>
          <div className="mt-1 font-mono text-lg font-bold text-[var(--text-primary)]">
            {snapshot.memoryBytes != null ? formatBytes(snapshot.memoryBytes) : "—"}
          </div>
        </div>
        <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] p-3">
          <div className="text-[11px] text-[var(--text-secondary)]">Tasks / PIDs</div>
          <div className="mt-1 font-mono text-lg font-bold text-[var(--text-primary)]">
            {snapshot.tasks ?? "—"}
          </div>
        </div>
        <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] p-3">
          <div className="text-[11px] text-[var(--text-secondary)]">Disk I/O (R / W)</div>
          <div className="mt-1 font-mono text-xs font-semibold text-[var(--text-primary)]">
            {snapshot.ioReadBps != null ? formatBytesPerSec(snapshot.ioReadBps) : "—"} /{" "}
            {snapshot.ioWriteBps != null ? formatBytesPerSec(snapshot.ioWriteBps) : "—"}
          </div>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>CPU &amp; Memory History ({history.length} samples)</CardTitle>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--text-secondary)]">
              No historical samples recorded for this unit yet.
            </div>
          ) : (
            <EChartBox option={option} height={220} />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent Journal Logs for {snapshot.unit} ({journalLines.length})</CardTitle>
        </CardHeader>
        <CardContent>
          {journalLines.length === 0 ? (
            <div className="py-4 text-center text-xs text-[var(--text-secondary)]">
              No recent journal entries found for this unit.
            </div>
          ) : (
            <div className="max-h-72 overflow-y-auto space-y-1 font-mono text-[11px]">
              {journalLines.slice(0, 80).map((entry, idx) => (
                <div
                  key={`${entry.cursor}-${idx}`}
                  className="flex gap-2 border-b border-[var(--border)] pb-1 text-[var(--text-secondary)]"
                >
                  <span className="shrink-0 text-[var(--text-muted)]">
                    {formatTimestamp(entry.timestamp)}
                  </span>
                  <span className="shrink-0 font-semibold text-[var(--accent)]">
                    [{entry.severity}]
                  </span>
                  <span className="text-[var(--text-primary)] break-all">{entry.message}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
