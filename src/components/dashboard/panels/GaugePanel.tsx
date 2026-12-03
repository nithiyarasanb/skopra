import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "@/components/charts/EChartBox";
import { readComputedChartPalette } from "@/lib/themes";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { PanelRendererProps } from "./TimeSeriesPanel";

export function GaugePanel({ panel, series }: PanelRendererProps) {
  const theme = useSentinelStore((s) => s.theme);
  const first = series[0];
  const latest = first?.points[first.points.length - 1]?.value ?? 0;

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    let activeColor = p.ok;
    for (const t of panel.thresholds) {
      if (latest >= t.value && t.tone === "crit") activeColor = p.thresholdCrit;
      else if (latest >= t.value && t.tone === "warn" && activeColor !== p.thresholdCrit) {
        activeColor = p.thresholdWarn;
      }
    }

    return {
      backgroundColor: "transparent",
      series: [
        {
          type: "gauge",
          startAngle: 200,
          endAngle: -20,
          min: 0,
          max: panel.unit === "%" ? 100 : Math.max(100, Math.ceil(latest * 1.25)),
          progress: { show: true, width: 10, itemStyle: { color: activeColor } },
          axisLine: { lineStyle: { width: 10, color: [[1, p.border]] } },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          pointer: { show: false },
          detail: {
            valueAnimation: true,
            fontSize: 18,
            fontWeight: 700,
            color: p.textPrimary,
            formatter: `{value}${panel.unit === "%" ? "%" : ""}`,
            offsetCenter: [0, "10%"],
          },
          data: [{ value: Number(latest.toFixed(1)), name: first?.label ?? "" }],
          title: { fontSize: 10, color: p.textSecondary, offsetCenter: [0, "55%"] },
        },
      ],
    };
  }, [latest, panel.thresholds, panel.unit, first?.label, theme]);

  return <EChartBox option={option} height={Math.max(170, panel.h * 44)} />;
}
