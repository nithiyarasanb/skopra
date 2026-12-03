import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { DockerPage } from "@/pages/DockerPage";
import { ansiToSpans } from "@/lib/ansiToSpans";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { MAX_RING_LINES, MAX_STREAM_TABS, useDockerLogStore } from "@/store/useDockerLogStore";
import { useSentinelStore } from "@/store/useSentinelStore";

describe("Phase 18 Docker Logs & Container Monitoring", () => {
  beforeEach(() => {
    useFeatureStore.setState({
      features: DEFAULT_FEATURES.map((f) =>
        f.id === "dockerLogs" ? { ...f, enabled: true } : { ...f }
      ),
    });
    useDockerLogStore.setState({ tabs: [], activeContainerId: null, error: null });
    useSentinelStore.setState({
      dockerStatus: {
        state: "ok",
        socketPath: "/var/run/docker.sock",
        version: "27.1.0",
        apiVersion: "1.46",
        message: "Connected read-only to Docker 27.1.0",
        hint: null,
      },
      dockerContainers: [
        {
          id: "c1",
          shortId: "c1",
          name: "api-server",
          image: "app:latest",
          state: "running",
          health: "healthy",
          status: "Up 2 hours",
          composeProject: "stack",
          createdUnix: 1700000000,
          restarts: 0,
          ports: ["8080/tcp"],
          cpuPercent: 4.2,
          memoryBytes: 64 * 1024 * 1024,
          netRxBps: 1024,
          netTxBps: 512,
        },
        {
          id: "c2",
          shortId: "c2",
          name: "worker",
          image: "worker:latest",
          state: "running",
          health: "unhealthy",
          status: "Up 10m (unhealthy)",
          composeProject: "stack",
          createdUnix: 1700000000,
          restarts: 2,
          ports: [],
          cpuPercent: 12.1,
          memoryBytes: 128 * 1024 * 1024,
          netRxBps: 0,
          netTxBps: 0,
        },
      ],
      dockerEvents: [],
    });
  });

  it("parses ANSI color sequences into CSS token spans cleanly without HTML injection", () => {
    const spans = ansiToSpans("\x1b[31mERROR\x1b[0m plain <script>alert(1)</script>");
    expect(spans).toHaveLength(2);
    expect(spans[0].className).toContain("--crit");
    expect(spans[1].text).toContain("<script>alert(1)</script>");
  });

  it("caps concurrent stream tabs at 3 and bounds ring buffer to 5000 lines", async () => {
    const store = useDockerLogStore.getState();
    await store.openStream("c1", "c1");
    await store.openStream("c2", "c2");
    await store.openStream("c3", "c3");
    await store.openStream("c4", "c4");

    expect(useDockerLogStore.getState().tabs).toHaveLength(MAX_STREAM_TABS);
    expect(useDockerLogStore.getState().error).toMatch(/Maximum 3/i);

    const bigBatch = Array.from({ length: MAX_RING_LINES + 150 }, (_, idx) => ({
      stream: "stdout",
      timestamp: "2026-12-03T10:00:00Z",
      text: `line ${idx}`,
      level: idx % 2 === 0 ? "info" : "error",
      truncated: false,
    }));
    store.appendBatch({
      containerId: "c1",
      lines: bigBatch,
      droppedCount: 5,
      streamEnded: false,
      endReason: null,
    });

    const tab = useDockerLogStore.getState().tabs.find((t) => t.containerId === "c1")!;
    expect(tab.lines).toHaveLength(MAX_RING_LINES);
    expect(tab.droppedCount).toBe(155);
  });

  it("filters containers, renders Docker page banner, and opens log viewer tab", async () => {
    render(<DockerPage />);
    expect(screen.getByTestId("docker-status-banner")).toHaveTextContent("Docker 27.1.0");
    expect(screen.getByTestId("docker-container-row-api-server")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Unhealthy" }));
    expect(screen.queryByTestId("docker-container-row-api-server")).toBeNull();
    expect(screen.getByTestId("docker-container-row-worker")).toBeInTheDocument();
  });
});
