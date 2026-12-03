import type { ComponentType } from "react";
import type { PanelType } from "@/types/telemetry";
import { BarPanel } from "./panels/BarPanel";
import { GaugePanel } from "./panels/GaugePanel";
import { HeatmapPanel } from "./panels/HeatmapPanel";
import { StatPanel } from "./panels/StatPanel";
import { StateTimelinePanel } from "./panels/StateTimelinePanel";
import { TablePanel } from "./panels/TablePanel";
import { TimeSeriesPanel, type PanelRendererProps } from "./panels/TimeSeriesPanel";

export const PANEL_REGISTRY: Record<PanelType, ComponentType<PanelRendererProps>> = {
  "time-series": TimeSeriesPanel,
  stat: StatPanel,
  gauge: GaugePanel,
  bar: BarPanel,
  table: TablePanel,
  "state-timeline": StateTimelinePanel,
  heatmap: HeatmapPanel,
};

export const PANEL_TYPE_LABELS: Array<{ id: PanelType; label: string }> = [
  { id: "time-series", label: "Time Series" },
  { id: "stat", label: "Stat" },
  { id: "gauge", label: "Gauge" },
  { id: "bar", label: "Bar Chart" },
  { id: "table", label: "Table" },
  { id: "state-timeline", label: "State Timeline" },
  { id: "heatmap", label: "Heatmap" },
];
