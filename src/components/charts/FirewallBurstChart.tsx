import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "./EChartBox";
import type { FirewallIpSummary } from "@/types/telemetry";
import { readComputedChartPalette } from "@/lib/themes";
import { useSentinelStore } from "@/store/useSentinelStore";

export function FirewallBurstChart({
  summaries,
  height = 220,
}: {
  summaries: FirewallIpSummary[];
  height?: number;
}) {
  const theme = useSentinelStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const top = summaries.slice(0, 10);
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: p.card,
        borderColor: p.border,
        textStyle: { color: p.textPrimary, fontSize: 11 },
      },
      legend: {
        top: 0,
        right: 8,
        textStyle: { color: p.textSecondary, fontSize: 11 },
        data: ["BLOCK", "ALLOW"],
      },
      grid: { left: 110, right: 20, top: 28, bottom: 24 },
      xAxis: {
        type: "value",
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: top.map((s) => s.sourceIp),
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textPrimary, fontSize: 10, fontFamily: "monospace" },
      },
      series: [
        {
          name: "BLOCK",
          type: "bar",
          stack: "total",
          data: top.map((s) => s.blockCount),
          itemStyle: { color: p.crit },
        },
        {
          name: "ALLOW",
          type: "bar",
          stack: "total",
          data: top.map((s) => s.allowCount),
          itemStyle: { color: p.ok },
        },
      ],
    };
  }, [summaries, theme]);

  return <EChartBox option={option} height={height} />;
}
