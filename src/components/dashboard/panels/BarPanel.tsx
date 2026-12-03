import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "@/components/charts/EChartBox";
import { readComputedChartPalette } from "@/lib/themes";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function BarPanel({ panel, series }: PanelRendererProps) {
  const theme = useSentinelStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const names = series.map((s) => s.label || s.metric);
    const values = series.map((s) => {
      const last = s.points[s.points.length - 1]?.value ?? 0;
      return Number(last.toFixed(2));
    });

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        backgroundColor: p.panelBg,
        borderColor: p.panelBorder,
        textStyle: { color: p.textPrimary, fontSize: 11 },
      },
      grid: { left: 48, right: 16, top: 18, bottom: 28 },
      xAxis: {
        type: "category",
        data: names,
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      series: [
        {
          type: "bar",
          data: values.map((v, idx) => ({
            value: v,
            itemStyle: { color: p.series[idx % p.series.length] },
          })),
          barMaxWidth: 32,
        },
      ],
    };
  }, [series, theme]);

  if (series.length === 0) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-[var(--text-secondary)]">
        No bar series to display.
      </div>
    );
  }

  return <EChartBox option={option} height={Math.max(170, panel.h * 44)} />;
}
