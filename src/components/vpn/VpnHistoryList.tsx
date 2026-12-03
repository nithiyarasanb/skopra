import { formatDateTime } from "@/lib/utils";
import { StatusBadge } from "@/components/shared/StatusBadge";
import type { VpnEventRecord } from "@/types/telemetry";

export function VpnHistoryList({ events }: { events: VpnEventRecord[] }) {
  if (events.length === 0) {
    return (
      <div className="py-4 text-center text-xs text-[var(--text-secondary)]">
        No VPN lifecycle actions recorded yet.
      </div>
    );
  }

  return (
    <div className="space-y-1.5 max-h-56 overflow-y-auto" data-testid="vpn-history-list">
      {events.map((ev) => {
        const level =
          ev.outcome === "error" || ev.outcome === "failed"
            ? "critical"
            : ev.outcome === "connected" || ev.outcome === "ok"
              ? "ok"
              : ev.outcome === "cancelled" || ev.outcome === "disconnected"
                ? "warning"
                : "info";
        return (
          <div
            key={ev.id}
            className="flex flex-wrap items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5 text-xs"
          >
            <div className="flex items-center gap-2 min-w-0">
              <StatusBadge level={level} label={ev.outcome} />
              <span className="font-semibold text-[var(--text-primary)]">{ev.profile}</span>
              <span className="font-mono text-[11px] text-[var(--accent)]">{ev.action}</span>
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
        );
      })}
    </div>
  );
}
