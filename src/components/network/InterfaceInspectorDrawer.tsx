import { ArrowUpRight, Network, Route, X } from "lucide-react";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { inferInterfaceKind, isInterfaceUp } from "@/lib/networkTopology";
import { formatBytes, formatBytesPerSec } from "@/lib/utils";
import type { NetworkInterfaceInfo, NetworkRouteSummary } from "@/types/telemetry";

export function InterfaceInspectorDrawer({
  iface,
  routes,
  showAllRoutes,
  onClose,
  onNavigate,
}: {
  iface: NetworkInterfaceInfo | null;
  routes: NetworkRouteSummary[];
  showAllRoutes: boolean;
  onClose: () => void;
  onNavigate?: (target: "docker" | "services" | "firewall") => void;
}) {
  if (!iface && !showAllRoutes) return null;

  const matchingRoutes = iface
    ? routes.filter((r) => r.interface === iface.name)
    : routes;

  return (
    <div
      data-testid="topology-inspector-drawer"
      className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-3.5 text-xs space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {iface ? (
            <>
              <Network className="h-4 w-4 text-[var(--accent)]" />
              <span className="font-mono text-sm font-semibold text-[var(--text-primary)]">
                {iface.name}
              </span>
              <StatusBadge
                level={isInterfaceUp(iface) ? "ok" : "critical"}
                label={iface.operState.toUpperCase()}
              />
              <StatusBadge level="info" label={inferInterfaceKind(iface).toUpperCase()} />
              {iface.master && (
                <StatusBadge level="muted" label={`master: ${iface.master}`} />
              )}
            </>
          ) : (
            <>
              <Route className="h-4 w-4 text-[var(--accent)]" />
              <span className="text-sm font-semibold text-[var(--text-primary)]">
                Kernel IPv4 Routing Table ({matchingRoutes.length})
              </span>
            </>
          )}
        </div>

        <div className="flex items-center gap-2">
          {iface &&
            (iface.name === "docker0" || iface.name.startsWith("br-")) &&
            onNavigate && (
              <Button size="sm" variant="outline" onClick={() => onNavigate("docker")}>
                Open Docker
                <ArrowUpRight className="h-3 w-3" />
              </Button>
            )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="rounded p-1 text-[var(--text-secondary)] hover:bg-[var(--card-hover)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {iface && (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 font-mono text-[11px]">
          <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-2">
            <div className="text-[var(--text-muted)]">MAC / MTU</div>
            <div className="mt-0.5 text-[var(--text-primary)] truncate">
              {iface.mac ?? "—"} · MTU {iface.mtu}
            </div>
          </div>
          <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-2">
            <div className="text-[var(--text-muted)]">IP Addresses</div>
            <div className="mt-0.5 text-[var(--text-primary)] truncate">
              {[...iface.ipv4Addrs, ...iface.ipv6Addrs].join(", ") || "None assigned"}
            </div>
          </div>
          <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-2">
            <div className="text-[var(--text-muted)]">Rate / Total</div>
            <div className="mt-0.5 text-[var(--text-primary)] tabular-nums truncate">
              ↓{formatBytesPerSec(iface.rxRateBps)} ↑{formatBytesPerSec(iface.txRateBps)} (
              {formatBytes(iface.rxBytes)} / {formatBytes(iface.txBytes)})
            </div>
          </div>
          <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-2">
            <div className="text-[var(--text-muted)]">Packets / Err / Drop</div>
            <div className="mt-0.5 text-[var(--text-primary)] tabular-nums truncate">
              {iface.rxPackets + iface.txPackets} pkts ·{" "}
              {iface.rxErrors + iface.txErrors} err · {iface.rxDrops + iface.txDrops} drop
            </div>
          </div>
        </div>
      )}

      {matchingRoutes.length > 0 && (
        <div className="space-y-1">
          <div className="text-[11px] font-medium text-[var(--text-secondary)]">
            {iface ? `Routes via ${iface.name}` : "Main IPv4 Routes"} ({matchingRoutes.length})
          </div>
          <div className="max-h-36 overflow-y-auto rounded border border-[var(--border)] bg-[var(--bg)] p-2 font-mono text-[11px] space-y-1">
            {matchingRoutes.map((r, idx) => (
              <div
                key={`${r.destination}-${r.interface}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)]/50 pb-1 last:border-0 last:pb-0"
              >
                <span className="text-[var(--text-primary)]">
                  <strong>{r.destination}</strong>{" "}
                  {r.gateway ? `via ${r.gateway}` : "dev link"}{" "}
                  <span className="text-[var(--accent)]">dev {r.interface}</span>
                </span>
                {r.metric != null && (
                  <span className="text-[10px] text-[var(--text-muted)]">metric {r.metric}</span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
