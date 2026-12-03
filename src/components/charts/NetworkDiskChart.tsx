import { useMemo } from "react";
import type { EChartsOption } from "echarts";
import { EChartBox } from "./EChartBox";
import type { MetricHistoryPoint } from "@/types/telemetry";
import { formatBytesPerSec, formatTimestamp } from "@/lib/utils";
import { readComputedChartPalette } from "@/lib/themes";
import { useSentinelStore } from "@/store/useSentinelStore";

export function NetworkDiskChart({
  data,
  height = 240,
}: {
  data: MetricHistoryPoint[];
  height?: number;
}) {
  const theme = useSentinelStore((s) => s.theme);

  const option = useMemo<EChartsOption>(() => {
    const p = readComputedChartPalette();
    const labels = data.map((d) => formatTimestamp(d.timestamp));
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        backgroundColor: p.card,
        borderColor: p.border,
        textStyle: { color: p.textPrimary, fontSize: 11 },
        valueFormatter: (val) => formatBytesPerSec(Number(val ?? 0)),
      },
      legend: {
        top: 0,
        right: 8,
        textStyle: { color: p.textSecondary, fontSize: 11 },
        data: ["Net RX", "Net TX", "Disk Read", "Disk Write"],
      },
      grid: { left: 58, right: 16, top: 32, bottom: 24 },
      xAxis: {
        type: "category",
        data: labels,
        axisLine: { lineStyle: { color: p.border } },
        axisLabel: { color: p.textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        min: 0,
        splitLine: { lineStyle: { color: p.border, type: "dashed" } },
        axisLabel: {
          color: p.textSecondary,
          fontSize: 10,
          formatter: (val: number) =>
            val >= 1024 * 1024
              ? `${(val / (1024 * 1024)).toFixed(1)}M`
              : val >= 1024
                ? `${(val / 1024).toFixed(0)}K`
                : `${val}`,
        },
      },
      series: [
        {
          name: "Net RX",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          data: data.map((d) => Math.round(d.rxBytesPerSec)),
          lineStyle: { width: 2, color: p.accent },
        },
        {
          name: "Net TX",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          data: data.map((d) => Math.round(d.txBytesPerSec)),
          lineStyle: { width: 2, color: p.info },
        },
        {
          name: "Disk Read",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          data: data.map((d) => Math.round(d.diskReadBytesPerSec)),
          lineStyle: { width: 1.5, color: p.ok },
        },
        {
          name: "Disk Write",
          type: "line",
          smooth: 0.2,
          showSymbol: false,
          data: data.map((d) => Math.round(d.diskWriteBytesPerSec)),
          lineStyle: { width: 1.5, color: p.warn },
        },
      ],
    };
  }, [data, theme]);

  return <EChartBox option={option} height={height} />;
}
