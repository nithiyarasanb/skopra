import { formatBytes, formatDuration } from "@/lib/utils";
import type { VpnSessionInfo } from "@/types/telemetry";

export function VpnSessionStats({ session }: { session: VpnSessionInfo }) {
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[var(--text-secondary)]">
      {session.interface && (
        <span>
          iface: <strong className="text-[var(--text-primary)]">{session.interface}</strong>
        </span>
      )}
      {session.localIp && (
        <span>
          IP: <strong className="text-[var(--text-primary)]">{session.localIp}</strong>
        </span>
      )}
      {session.connectedSecs != null && (
        <span className="tabular-nums">
          up: <strong className="text-[var(--text-primary)]">{formatDuration(session.connectedSecs)}</strong>
        </span>
      )}
      {(session.bytesIn > 0 || session.bytesOut > 0) && (
        <span className="tabular-nums">
          rx/tx:{" "}
          <strong className="text-[var(--text-primary)]">
            {formatBytes(session.bytesIn)} / {formatBytes(session.bytesOut)}
          </strong>
        </span>
      )}
    </div>
  );
}
