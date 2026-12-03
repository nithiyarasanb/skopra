import { AlertOctagon, AlertTriangle, ArrowUpRight, Info, X } from "lucide-react";
import { useSentinelStore } from "@/store/useSentinelStore";

export function ToastHost() {
  const toasts = useSentinelStore((s) => s.toasts);
  const dismissToast = useSentinelStore((s) => s.dismissToast);
  const navigateTarget = useSentinelStore((s) => s.navigateTarget);

  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      data-testid="toast-host"
      className="fixed bottom-4 right-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2"
    >
      {toasts.map((toast) => {
        const isCrit = toast.severity === "critical";
        const isWarn = toast.severity === "warning";
        return (
          <div
            key={toast.id}
            role="status"
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--card)] p-3 shadow-lg"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-start gap-2 min-w-0">
                {isCrit ? (
                  <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-[var(--crit)]" />
                ) : isWarn ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--warn)]" />
                ) : (
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-[var(--info)]" />
                )}
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                    <span>Strix · {toast.category}</span>
                    <span className="rounded border border-[var(--border)] bg-[var(--bg)] px-1 py-0 text-[9px] font-medium normal-case text-[var(--text-muted)]">
                      In-app
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-[var(--text-primary)]">
                    {toast.title}
                  </div>
                  <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-secondary)] break-words">
                    {toast.body}
                  </p>
                  {toast.target && (
                    <button
                      type="button"
                      onClick={() => {
                        navigateTarget(toast.target!, null);
                        dismissToast(toast.id);
                      }}
                      className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-[var(--accent)] hover:underline"
                    >
                      <span>Open</span>
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>
              <button
                type="button"
                aria-label="Dismiss toast"
                onClick={() => dismissToast(toast.id)}
                className="rounded p-0.5 text-[var(--text-secondary)] hover:bg-[var(--card-hover)]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}
