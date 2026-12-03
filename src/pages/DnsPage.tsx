import { useMemo } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Activity, Globe, Play, RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { DataTable } from "@/components/shared/DataTable";
import { formatDateTime } from "@/lib/utils";
import type { DnsProbeResult } from "@/types/telemetry";
import { useSentinelStore } from "@/store/useSentinelStore";

export function DnsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const dns = useSentinelStore((s) => s.dns);
  const dnsHistory = useSentinelStore((s) => s.dnsHistory);
  const runDnsDiagnostics = useSentinelStore((s) => s.runDnsDiagnostics);

  const probeColumns = useMemo<ColumnDef<DnsProbeResult, unknown>[]>(
    () => [
      {
        accessorKey: "server",
        header: "DNS Server",
        cell: (info) => (
          <span className="font-mono text-[var(--accent)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "domain",
        header: "Target Domain",
        cell: (info) => (
          <span className="font-mono text-[var(--text-primary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "rcode",
        header: "RCODE",
        cell: ({ row }) => (
          <StatusBadge
            level={row.original.success ? "ok" : "critical"}
            label={row.original.rcode}
          />
        ),
      },
      {
        accessorKey: "latencyMs",
        header: "Latency",
        cell: ({ row }) => (
          <span className="font-mono tabular-nums">{row.original.latencyMs.toFixed(1)} ms</span>
        ),
      },
      {
        accessorKey: "resolvedIps",
        header: "Resolved Addresses / Error",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {row.original.resolvedIps.length > 0
              ? row.original.resolvedIps.join(", ")
              : row.original.errorDetail ?? "No records"}
          </span>
        ),
      },
    ],
    []
  );

  const avgLatency = useMemo(() => {
    const ok = dns?.probes.filter((p) => p.success) ?? [];
    if (ok.length === 0) return null;
    return ok.reduce((sum, p) => sum + p.latencyMs, 0) / ok.length;
  }, [dns]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          {embedded ? (
            <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
              DNS Resolution &amp; Resolver Diagnostics
            </h2>
          ) : (
            <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              DNS Resolution &amp; Resolver Diagnostics
            </h1>
          )}
          <p className="text-xs text-[var(--text-secondary)]">
            Monitors NXDOMAIN, SERVFAIL, REFUSED, timeouts, resolver transitions, and internet isolation (read-only)
          </p>
        </div>
        <Button size="sm" onClick={() => void runDnsDiagnostics()}>
          <Play className="h-3.5 w-3.5" />
          Run Diagnostics Now
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          title="Diagnosis"
          value={dns ? dns.suspectedCause : "—"}
          subtitle={dns ? `Mode: ${dns.resolverMode}` : "Awaiting probe"}
          status={!dns ? "neutral" : dns.dnsHealthy ? "ok" : "critical"}
          icon={<Globe className="h-3.5 w-3.5 text-[var(--info)]" />}
        />
        <MetricCard
          title="Active Resolver"
          value={dns?.activeDnsServer ?? "—"}
          subtitle={
            dns?.serverChanged
              ? `Changed from ${dns.previousServers.join(", ")}`
              : `${dns?.configuredServers.length ?? 0} configured`
          }
          status={dns?.serverChanged ? "warning" : "neutral"}
          icon={<RefreshCw className="h-3.5 w-3.5 text-[var(--warn)]" />}
        />
        <MetricCard
          title="Average DNS RTT"
          value={avgLatency != null ? `${avgLatency.toFixed(1)} ms` : "—"}
          subtitle={`${dns?.probes.filter((p) => p.success).length ?? 0}/${dns?.probes.length ?? 0} probes succeeded`}
          status={avgLatency != null && avgLatency > 250 ? "warning" : "ok"}
          icon={<Activity className="h-3.5 w-3.5 text-[var(--ok)]" />}
        />
        <MetricCard
          title="Internet vs VPN State"
          value={dns ? (dns.internetReachable ? "Internet UP" : "Internet DOWN") : "—"}
          subtitle={dns?.vpnActive ? "VPN tunnel active" : "Direct routing"}
          status={!dns ? "neutral" : dns.internetReachable ? "ok" : "critical"}
        />
      </div>

      {dns && dns.recommendations.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Non-Destructive Diagnostic Assessment</CardTitle>
            <StatusBadge level="muted" label="No DNS changes applied" />
          </CardHeader>
          <CardContent className="space-y-1.5 text-xs text-[var(--text-primary)]">
            {dns.recommendations.map((rec, i) => (
              <div
                key={i}
                className="rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2"
              >
                {rec}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Latest Probe Matrix</CardTitle>
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {dns ? formatDateTime(dns.timestamp) : "—"}
          </span>
        </CardHeader>
        <CardContent>
          <DataTable columns={probeColumns} data={dns?.probes ?? []} pageSize={12} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent Diagnostic Runs ({dnsHistory.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-1.5 max-h-60 overflow-y-auto">
          {dnsHistory.map((item, idx) => (
            <div
              key={`${item.timestamp}-${idx}`}
              className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <StatusBadge
                  level={item.dnsHealthy ? "ok" : "critical"}
                  label={item.suspectedCause}
                />
                <span className="font-mono text-[var(--text-primary)]">
                  {item.configuredServers.join(", ") || "none"}
                </span>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-secondary)]">
                {formatDateTime(item.timestamp)}
              </span>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
