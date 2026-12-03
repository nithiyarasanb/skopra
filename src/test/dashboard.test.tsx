import { beforeEach, describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { DashboardGrid } from "@/components/dashboard/DashboardGrid";
import { useDashboardStore, substituteQueryVariables } from "@/store/useDashboardStore";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import type { PanelDef } from "@/types/telemetry";

describe("Phase 15 Dashboards, Variables & Feature-Gated Panels", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES.map((f) => ({ ...f })) });
    useDashboardStore.setState({
      variables: { host: "ws-01", service: "nginx.service", iface: "eth0", target: "api" },
    });
  });

  it("substitutes template variables and drops wildcards", () => {
    const vars = { host: "ws-01", service: "*", iface: "eth0", target: "all" };
    const out = substituteQueryVariables(
      { host: "$host", service: "$service", iface: "$iface", target: "$target" },
      vars
    );
    expect(out).toEqual({ host: "ws-01", iface: "eth0" });
  });

  it("renders stat, table, and state-timeline panels and gates disabled-module panels", () => {
    const panels: PanelDef[] = [
      {
        id: "cpu-stat",
        title: "CPU Stat",
        panelType: "stat",
        x: 0,
        y: 0,
        w: 4,
        h: 3,
        unit: "%",
        queries: [{ metric: "system_cpu_percent", labels: {} }],
        thresholds: [{ value: 80, tone: "warn" }],
      },
      {
        id: "docker-timeline",
        title: "Container States",
        panelType: "state-timeline",
        x: 4,
        y: 0,
        w: 8,
        h: 3,
        unit: "state",
        queries: [{ metric: "docker_container_state", labels: { container: "api" } }],
        thresholds: [],
      },
    ];

    render(
      <DashboardGrid
        panels={panels}
        panelResults={{
          "cpu-stat": [
            {
              metric: "system_cpu_percent",
              unit: "%",
              label: "CPU %",
              points: [{ timestamp: new Date().toISOString(), value: 42.5 }],
            },
          ],
        }}
        catalog={[
          {
            name: "docker_container_state",
            unit: "state",
            description: "Docker container active state",
            sourceFeature: "dockerLogs",
            labelKeys: ["container"],
            knownLabels: { container: ["api"] },
          },
        ]}
        editable={false}
        onEditPanel={() => {}}
        onDeletePanel={() => {}}
      />
    );

    expect(screen.getByTestId("dashboard-panel-cpu-stat")).toHaveTextContent("42.5%");
    expect(screen.getByTestId("dashboard-panel-docker-timeline")).toHaveTextContent(
      /Docker logs is disabled/i
    );
  });
});
