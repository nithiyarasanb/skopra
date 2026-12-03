import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ContainerTable } from "@/components/docker/ContainerTable";
import { DockerLogViewer } from "@/components/docker/DockerLogViewer";
import { DockerStatusBanner } from "@/components/docker/DockerStatusBanner";
import { LogExportDialog } from "@/components/docker/LogExportDialog";
import { formatDateTime } from "@/lib/utils";
import { useDockerLogStore } from "@/store/useDockerLogStore";
import { useFeature } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { DockerLogLine } from "@/types/telemetry";

export function DockerPage() {
  const enabled = useFeature("dockerLogs");
  const dockerStatus = useSentinelStore((s) => s.dockerStatus);
  const dockerContainers = useSentinelStore((s) => s.dockerContainers);
  const dockerEvents = useSentinelStore((s) => s.dockerEvents);
  const selectedDockerContainerId = useSentinelStore((s) => s.selectedDockerContainerId);
  const setSelectedDockerContainerId = useSentinelStore((s) => s.setSelectedDockerContainerId);
  const fetchDockerData = useSentinelStore((s) => s.fetchDockerData);

  const activeContainerId = useDockerLogStore((s) => s.activeContainerId);
  const openStream = useDockerLogStore((s) => s.openStream);

  const [exportState, setExportState] = useState<{
    open: boolean;
    containerName: string;
    lines: DockerLogLine[];
  }>({ open: false, containerName: "", lines: [] });

  useEffect(() => {
    if (enabled) {
      void fetchDockerData();
    }
  }, [enabled, fetchDockerData]);

  useEffect(() => {
    if (!enabled || !selectedDockerContainerId) return;
    const match = dockerContainers.find(
      (c) => c.id === selectedDockerContainerId || c.name === selectedDockerContainerId
    );
    const label = match?.name ?? selectedDockerContainerId;
    void openStream(match?.id ?? selectedDockerContainerId, label);
    setSelectedDockerContainerId(null);
  }, [
    enabled,
    selectedDockerContainerId,
    dockerContainers,
    openStream,
    setSelectedDockerContainerId,
  ]);

  return (
    <FeatureGate feature="dockerLogs">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              Docker Logs
            </h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Read-only Docker Unix socket inspector · up to 3 concurrent streams · secrets masked · cleared on lock
            </p>
          </div>
          <Button size="sm" variant="outline" onClick={() => void fetchDockerData()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>

        <DockerStatusBanner status={dockerStatus} />

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-4">
            <ContainerTable
              containers={dockerContainers}
              activeContainerId={activeContainerId}
              onSelectFollow={(c) => void openStream(c.id, c.name)}
            />
          </div>

          <div className="xl:col-span-8">
            <DockerLogViewer
              onRequestExport={(containerName, lines) =>
                setExportState({ open: true, containerName, lines })
              }
            />
          </div>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Recent Container Lifecycle Events ({dockerEvents.length})</CardTitle>
            <StatusBadge level="muted" label="No Log Lines Persisted" />
          </CardHeader>
          <CardContent>
            {dockerEvents.length === 0 ? (
              <div className="py-4 text-center text-xs text-[var(--text-secondary)]">
                No recent Docker events captured yet.
              </div>
            ) : (
              <div className="space-y-1.5 max-h-48 overflow-y-auto text-xs">
                {dockerEvents.slice(0, 40).map((ev) => (
                  <div
                    key={ev.id}
                    className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <StatusBadge
                        level={
                          ev.action === "oom" || ev.action === "die"
                            ? "critical"
                            : ev.action === "health_status" || ev.action === "restart"
                              ? "warning"
                              : "info"
                        }
                        label={ev.action}
                      />
                      <span className="font-mono font-semibold text-[var(--text-primary)] truncate">
                        {ev.container}
                      </span>
                      {ev.detail && (
                        <span className="truncate text-[11px] text-[var(--text-secondary)]">
                          {ev.detail}
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[10px] text-[var(--text-secondary)] shrink-0">
                      {formatDateTime(ev.timestamp)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <LogExportDialog
          open={exportState.open}
          onOpenChange={(open) => setExportState((s) => ({ ...s, open }))}
          containerName={exportState.containerName}
          lines={exportState.lines}
        />
      </div>
    </FeatureGate>
  );
}
