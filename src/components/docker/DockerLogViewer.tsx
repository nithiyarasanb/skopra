import { useEffect, useMemo, useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { AlertTriangle, X } from "lucide-react";
import { ansiToSpans } from "@/lib/ansiToSpans";
import { getLogLevelStyle } from "@/lib/logLevel";
import { useDockerLogStore } from "@/store/useDockerLogStore";
import type { DockerLogLine } from "@/types/telemetry";
import { LogToolbar } from "./LogToolbar";

function tryPrettyJson(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

export function DockerLogViewer({
  onRequestExport,
}: {
  onRequestExport: (containerName: string, lines: DockerLogLine[]) => void;
}) {
  const tabs = useDockerLogStore((s) => s.tabs);
  const activeContainerId = useDockerLogStore((s) => s.activeContainerId);
  const error = useDockerLogStore((s) => s.error);
  const setActiveContainerId = useDockerLogStore((s) => s.setActiveContainerId);
  const openStream = useDockerLogStore((s) => s.openStream);
  const closeStream = useDockerLogStore((s) => s.closeStream);
  const setPaused = useDockerLogStore((s) => s.setPaused);
  const updateTabOptions = useDockerLogStore((s) => s.updateTabOptions);
  const clearBuffer = useDockerLogStore((s) => s.clearBuffer);

  const activeTab = tabs.find((t) => t.containerId === activeContainerId) ?? tabs[0] ?? null;
  const scrollParentRef = useRef<HTMLDivElement | null>(null);

  const filteredLines = useMemo(() => {
    if (!activeTab) return [];
    let regex: RegExp | null = null;
    const rawFilter = activeTab.regexFilter.trim();
    if (rawFilter) {
      try {
        regex = new RegExp(rawFilter, "i");
      } catch {
        regex = null;
      }
    }

    return activeTab.lines.filter((line) => {
      if (line.stream === "stdout" && !activeTab.showStdout) return false;
      if (line.stream === "stderr" && !activeTab.showStderr) return false;
      if (rawFilter) {
        if (regex) return regex.test(line.text);
        return line.text.toLowerCase().includes(rawFilter.toLowerCase());
      }
      return true;
    });
  }, [activeTab]);

  const rowVirtualizer = useVirtualizer({
    count: filteredLines.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => (activeTab?.wrapLines || activeTab?.jsonExpand ? 44 : 24),
    overscan: 20,
  });

  useEffect(() => {
    if (activeTab?.autoScroll && filteredLines.length > 0) {
      rowVirtualizer.scrollToIndex(filteredLines.length - 1, { align: "end" });
    }
  }, [filteredLines.length, activeTab?.autoScroll, rowVirtualizer]);

  if (tabs.length === 0) {
    return (
      <div
        data-testid="docker-log-empty"
        className="flex h-full min-h-[26rem] flex-col items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--card)] p-6 text-center text-xs text-[var(--text-secondary)]"
      >
        <p className="font-medium text-[var(--text-primary)]">No live log stream selected</p>
        <p className="mt-1">
          Click <strong>Logs</strong> on any container to follow live output (up to 3 concurrent stream tabs).
        </p>
      </div>
    );
  }

  return (
    <div
      data-testid="docker-log-viewer"
      className="flex h-full min-h-[28rem] flex-col overflow-hidden rounded-lg border border-[var(--border)] bg-[var(--card)]"
    >
      <div className="flex items-center gap-1 overflow-x-auto border-b border-[var(--border)] bg-[var(--bg)] px-2 pt-1.5">
        {tabs.map((tab) => {
          const active = tab.containerId === activeTab?.containerId;
          return (
            <div
              key={tab.containerId}
              className={`flex items-center gap-2 rounded-t border border-b-0 px-2.5 py-1.5 text-xs ${
                active
                  ? "border-[var(--border)] bg-[var(--bg-elevated)] font-semibold text-[var(--accent)]"
                  : "border-transparent bg-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <button
                type="button"
                onClick={() => setActiveContainerId(tab.containerId)}
                className="font-mono truncate max-w-36"
              >
                {tab.containerName}
              </button>
              <span className="font-mono text-[10px] text-[var(--text-muted)]">
                {tab.lines.length}
              </span>
              <button
                type="button"
                aria-label={`Close ${tab.containerName} logs tab`}
                onClick={() => void closeStream(tab.containerId)}
                className="rounded p-0.5 hover:bg-[var(--card-hover)]"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          );
        })}
      </div>

      {error && (
        <div className="flex items-center gap-2 border-b border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-1.5 text-xs text-[var(--warn)]">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {activeTab && (
        <>
          <LogToolbar
            tab={activeTab}
            totalLines={filteredLines.length}
            onRestartWithParams={(patch) =>
              void openStream(activeTab.containerId, activeTab.containerName, patch)
            }
            onTogglePause={() => void setPaused(activeTab.containerId, !activeTab.paused)}
            onUpdateOptions={(patch) => updateTabOptions(activeTab.containerId, patch)}
            onJumpBottom={() => {
              updateTabOptions(activeTab.containerId, { autoScroll: true });
              if (filteredLines.length > 0) {
                rowVirtualizer.scrollToIndex(filteredLines.length - 1, { align: "end" });
              }
            }}
            onClear={() => clearBuffer(activeTab.containerId)}
            onOpenExport={() => onRequestExport(activeTab.containerName, filteredLines)}
          />

          {activeTab.droppedCount > 0 && (
            <div
              data-testid="docker-dropped-banner"
              className="flex items-center gap-2 border-b border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-1 font-mono text-[11px] text-[var(--warn)]"
            >
              <span className="h-px flex-1 bg-[var(--warn-border)]" />
              <span>⋯ {activeTab.droppedCount} lines dropped (bounded stream cap enforced)</span>
              <span className="h-px flex-1 bg-[var(--warn-border)]" />
            </div>
          )}

          {activeTab.streamEnded && (
            <div className="border-b border-[var(--border)] bg-[var(--bg)] px-3 py-1 font-mono text-[11px] text-[var(--text-secondary)]">
              Stream ended: {activeTab.endReason ?? "container stopped"}
            </div>
          )}

          <div
            ref={scrollParentRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 28;
              if (atBottom !== activeTab.autoScroll) {
                updateTabOptions(activeTab.containerId, { autoScroll: atBottom });
              }
            }}
            className="flex-1 overflow-y-auto bg-[var(--bg)] p-2 font-mono text-[11px]"
          >
            <div
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const line = filteredLines[vRow.index];
                if (!line) return null;
                const levelStyle = getLogLevelStyle(line.level);
                const prettyJson = activeTab.jsonExpand ? tryPrettyJson(line.text) : null;
                const spans = ansiToSpans(prettyJson ?? line.text);

                return (
                  <div
                    key={vRow.index}
                    data-index={vRow.index}
                    ref={rowVirtualizer.measureElement}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className={`flex items-start gap-2 border-b border-[var(--border)]/40 px-1.5 py-0.5 ${
                      activeTab.wrapLines ? "whitespace-pre-wrap break-all" : "whitespace-pre overflow-hidden"
                    }`}
                  >
                    {activeTab.showTimestamps && (
                      <span className="shrink-0 text-[10px] text-[var(--text-muted)] select-none">
                        {line.timestamp ? line.timestamp.slice(11, 23) : "--:--:--"}
                      </span>
                    )}
                    <span
                      className={`shrink-0 rounded border px-1 text-[10px] font-semibold ${levelStyle.badgeClass}`}
                    >
                      {levelStyle.label}
                    </span>
                    <span className={line.level === "error" || line.level === "warn" ? levelStyle.lineTintClass : "text-[var(--text-primary)]"}>
                      {spans.map((sp, spIdx) => (
                        <span key={spIdx} className={sp.className}>
                          {sp.text}
                        </span>
                      ))}
                      {line.truncated && (
                        <span className="ml-1 text-[10px] text-[var(--warn)]">[truncated 16KiB]</span>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] bg-[var(--bg-elevated)] px-3 py-1.5 font-mono text-[11px] text-[var(--text-secondary)]">
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${
                  activeTab.paused
                    ? "bg-[var(--warn)]"
                    : activeTab.streaming
                      ? "bg-[var(--ok)] animate-pulse"
                      : "bg-[var(--text-muted)]"
                }`}
              />
              <span className="text-[var(--text-primary)]">
                {activeTab.paused ? "Paused" : activeTab.streaming ? "Streaming" : activeTab.streamEnded ? "Ended" : "Idle"}
              </span>
              <span>· {filteredLines.length} lines</span>
            </span>
            <span>secrets masked · cleared on lock</span>
          </div>
        </>
      )}
    </div>
  );
}
