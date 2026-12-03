import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "./EChartBox";
import type { MetricHistoryPoint } from "@/types/telemetry";
import { formatTimestamp } from "@/lib/utils";
import { isSmoothTheme, readComputedChartPalette } from "@/lib/themes";
import { useSkopraStore } from "@/store/useSkopraStore";

export function CpuMemoryChart({
  data,
  height = 240,
}: {
  data: MetricHistoryPoint[];
  height?: number;
}) {
  const theme = useSkopraStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const smooth = isSmoothTheme(theme);
    const labels = data.map((d) => formatTimestamp(d.timestamp));
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        backgroundColor: p.card,
        borderColor: p.border,
        textStyle: { color: p.textPrimary, fontSize: 11 },
      },
      legend: {
        top: 0,
        right: 8,
        textStyle: { color: p.textSecondary, fontSize: 11 },
        data: ["CPU", "Memory"],
      },
      grid: { left: 40, right: 16, top: 32, bottom: 24 },
      xAxis: {
        type: "category",
        data: labels,
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        min: 0,
        max: 100,
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: { color: p.textSecondary, fontSize: 10, formatter: "{value}%" },
      },
      series: [
        {
          name: "CPU",
          type: "line",
          smooth: smooth ? 0.35 : 0.2,
          showSymbol: false,
          data: data.map((d) => Number(d.cpuUsagePct.toFixed(1))),
          lineStyle: { width: smooth ? 2.5 : 2, color: p.accent },
          itemStyle: { color: p.accent },
          areaStyle: smooth
            ? {
                color: {
                  type: "linear",
                  x: 0,
                  y: 0,
                  x2: 0,
                  y2: 1,
                  colorStops: [
                    { offset: 0, color: p.accentSoft },
                    { offset: 1, color: "transparent" },
                  ],
                },
              }
            : { color: p.accentSoft },
          markLine: {
            symbol: ["none", "none"],
            silent: true,
            label: {
              formatter: "80% warning",
              position: "insideEndTop",
              color: p.warn,
              fontSize: 10,
            },
            lineStyle: { color: p.warn, type: "dashed", width: 1 },
            data: [{ yAxis: 80 }],
          },
        },
        {
          name: "Memory",
          type: "line",
          smooth: smooth ? 0.35 : 0.2,
          showSymbol: false,
          data: data.map((d) => Number(d.ramUsagePct.toFixed(1))),
          lineStyle: { width: 2, color: p.cta, type: smooth ? "solid" : "dotted" },
          itemStyle: { color: p.cta },
          areaStyle: smooth
            ? { opacity: 0.08, color: p.cta }
            : undefined,
        },
      ],
    };
  }, [data, theme]);

  return <EChartBox option={option} height={height} />;
}
