import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "@/components/charts/EChartBox";
import { readComputedChartPalette } from "@/lib/themes";
import { formatTimestamp } from "@/lib/utils";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function HeatmapPanel({ panel, series }: PanelRendererProps) {
  const theme = useSentinelStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const xCats = (series[0]?.points ?? []).slice(-24).map((pt) => formatTimestamp(pt.timestamp));
    const yCats = series.map((s) => s.label || s.metric);
    const data: Array<[number, number, number]> = [];
    let maxVal = 1;

    series.forEach((s, yIdx) => {
      s.points.slice(-24).forEach((pt, xIdx) => {
        const v = Number(pt.value.toFixed(1));
        maxVal = Math.max(maxVal, v);
        data.push([xIdx, yIdx, v]);
      });
    });

    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        backgroundColor: p.panelBg,
        borderColor: p.panelBorder,
        textStyle: { color: p.textPrimary, fontSize: 11 },
      },
      grid: { left: 72, right: 16, top: 12, bottom: 28 },
      xAxis: {
        type: "category",
        data: xCats,
        axisLabel: { color: p.textSecondary, fontSize: 9 },
      },
      yAxis: {
        type: "category",
        data: yCats,
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      visualMap: {
        min: 0,
        max: maxVal,
        show: false,
        inRange: { color: [p.accentSoft, p.accent, p.warn, p.crit] },
      },
      series: [
        {
          type: "heatmap",
          data,
          label: { show: false },
        },
      ],
    };
  }, [series, theme]);

  if (series.length === 0 || series.every((s) => s.points.length === 0)) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-[var(--text-secondary)]">
        No heatmap data available.
      </div>
    );
  }

  return <EChartBox option={option} height={Math.max(170, panel.h * 44)} />;
}
