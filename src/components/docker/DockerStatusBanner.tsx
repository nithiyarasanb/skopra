import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import type { DockerStatusDto } from "@/types/telemetry";

export function DockerStatusBanner({ status }: { status: DockerStatusDto | null }) {
  if (!status) return null;

  if (status.state === "ok") {
    return (
      <div
        data-testid="docker-status-banner"
        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3.5 py-2 text-xs"
      >
        <span className="flex items-center gap-2 text-[var(--text-primary)]">
          <CheckCircle2 className="h-4 w-4 text-[var(--ok)] shrink-0" />
          <span>{status.message}</span>
        </span>
        <span className="font-mono text-[11px] text-[var(--text-secondary)]">
          {status.socketPath} · Read-Only GET Client
        </span>
      </div>
    );
  }

  const isPerm = status.state === "permission-denied";
  const isNotInstalled = status.state === "not-installed";

  return (
    <div
      data-testid="docker-status-banner"
      className={`rounded-lg border p-3.5 text-xs space-y-1.5 ${
        isPerm || status.state === "error"
          ? "border-[var(--crit-border)] bg-[var(--crit-soft)]"
          : "border-[var(--warn-border)] bg-[var(--warn-soft)]"
      }`}
    >
      <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
        {isPerm ? (
          <ShieldAlert className="h-4 w-4 text-[var(--crit)] shrink-0" />
        ) : isNotInstalled ? (
          <Info className="h-4 w-4 text-[var(--warn)] shrink-0" />
        ) : (
          <AlertTriangle className="h-4 w-4 text-[var(--warn)] shrink-0" />
        )}
        <span>{status.message}</span>
      </div>
      {status.hint && (
        <p className="font-mono text-[11px] text-[var(--text-secondary)]">{status.hint}</p>
      )}
      {isPerm && (
        <p className="text-[11px] text-[var(--text-secondary)]">
          Skopra never modifies system groups or `/var/run/docker.sock` ownership automatically.
        </p>
      )}
    </div>
  );
}
