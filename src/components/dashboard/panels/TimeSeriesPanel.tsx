import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "@/components/charts/EChartBox";
import { readComputedChartPalette } from "@/lib/themes";
import { formatTimestamp } from "@/lib/utils";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { MetricSeriesResult, PanelDef } from "@/types/telemetry";

export interface PanelRendererProps {
  panel: PanelDef;
  series: MetricSeriesResult[];
}

export function TimeSeriesPanel({ panel, series }: PanelRendererProps) {
  const theme = useSentinelStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const firstPoints = series[0]?.points ?? [];
    const labels = firstPoints.map((pt) => formatTimestamp(pt.timestamp));
    const thresholdLines = panel.thresholds.map((t) => ({
      yAxis: t.value,
      name: t.label ?? `${t.tone} ${t.value}`,
      lineStyle: {
        type: "dashed" as const,
        color:
          t.tone === "crit" ? p.thresholdCrit : t.tone === "warn" ? p.thresholdWarn : p.thresholdOk,
      },
      label: {
        formatter: t.label ?? `${t.value}${panel.unit}`,
        color: p.textSecondary,
        fontSize: 10,
      },
    }));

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
      },
      grid: { left: 44, right: 16, top: 28, bottom: 24 },
      xAxis: {
        type: "category",
        data: labels,
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      series: series.map((s, idx) => ({
        name: s.label || s.metric,
        type: "line" as const,
        smooth: 0.2,
        showSymbol: false,
        data: s.points.map((pt) => Number(pt.value.toFixed(2))),
        lineStyle: { width: 2, color: p.series[idx % p.series.length] },
        itemStyle: { color: p.series[idx % p.series.length] },
        areaStyle: idx === 0 ? { color: p.accentSoft } : undefined,
        markLine:
          idx === 0 && thresholdLines.length > 0
            ? { silent: true, symbol: "none", data: thresholdLines }
            : undefined,
      })),
    };
  }, [series, panel.thresholds, panel.unit, theme]);

  if (series.every((s) => s.points.length === 0)) {
    return (
      <div className="flex h-44 items-center justify-center text-xs text-[var(--text-secondary)]">
        No telemetry samples in selected range.
      </div>
    );
  }

  return <EChartBox option={option} height={Math.max(170, panel.h * 44)} />;
}
