import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "@/components/charts/EChartBox";
import { readComputedChartPalette } from "@/lib/themes";
import { formatTimestamp } from "@/lib/utils";
import { useSkopraStore } from "@/store/useSkopraStore";
import type { FirewallHistogramBucket } from "@/types/telemetry";

export function FirewallTimeHistogram({
  buckets,
  height = 140,
}: {
  buckets: FirewallHistogramBucket[];
  height?: number;
}) {
  const theme = useSkopraStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const labels = buckets.map((b) => formatTimestamp(b.timestamp));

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
        itemWidth: 10,
        itemHeight: 8,
        textStyle: { color: p.textSecondary, fontSize: 10 },
        data: ["BLOCK", "ALLOW", "AUDIT"],
      },
      grid: { left: 36, right: 12, top: 24, bottom: 20 },
      xAxis: {
        type: "category",
        data: labels,
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      series: [
        {
          name: "BLOCK",
          type: "bar",
          stack: "fw",
          barMaxWidth: 16,
          itemStyle: { color: p.crit, borderRadius: [2, 2, 0, 0] },
          data: buckets.map((b) => b.block),
        },
        {
          name: "ALLOW",
          type: "bar",
          stack: "fw",
          barMaxWidth: 16,
          itemStyle: { color: p.ok },
          data: buckets.map((b) => b.allow),
        },
        {
          name: "AUDIT",
          type: "bar",
          stack: "fw",
          barMaxWidth: 16,
          itemStyle: { color: p.warn },
          data: buckets.map((b) => b.audit),
        },
      ],
    };
  }, [buckets, theme]);

  if (buckets.length === 0) {
    return (
      <div className="flex h-[110px] items-center justify-center rounded-md border border-dashed border-[var(--border)] text-xs text-[var(--text-secondary)]">
        No matching firewall buckets in selected time window.
      </div>
    );
  }

  return <EChartBox option={option} height={height} />;
}
