import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Lock, Search, Shield, ShieldAlert } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { DataTable } from "@/components/shared/DataTable";
import { FirewallBurstChart } from "@/components/charts/FirewallBurstChart";
import { formatDateTime } from "@/lib/utils";
import type { FirewallEvent, FirewallIpSummary } from "@/types/telemetry";
import { useSentinelStore } from "@/store/useSentinelStore";

export function FirewallPage({ embedded = false }: { embedded?: boolean } = {}) {
  const status = useSentinelStore((s) => s.firewallStatus);
  const events = useSentinelStore((s) => s.firewallEvents);
  const ipSummaries = useSentinelStore((s) => s.firewallIpSummaries);
  const fetchFirewallData = useSentinelStore((s) => s.fetchFirewallData);

  const [actionFilter, setActionFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [hours, setHours] = useState(24);

  const applyFilters = () => {
    void fetchFirewallData({
      action: actionFilter === "ALL" ? undefined : actionFilter,
      search: search || undefined,
      hours,
    });
  };

  const eventColumns = useMemo<ColumnDef<FirewallEvent, unknown>[]>(
    () => [
      {
        accessorKey: "timestamp",
        header: "Timestamp",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
            {formatDateTime(String(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "action",
        header: "Action",
        cell: ({ row }) => (
          <StatusBadge
            level={
              row.original.action === "BLOCK"
                ? "critical"
                : row.original.action === "ALLOW"
                  ? "ok"
                  : "warning"
            }
            label={row.original.action}
          />
        ),
      },
      {
        accessorKey: "sourceIp",
        header: "Source IP",
        cell: (info) => (
          <span className="font-mono text-[var(--text-primary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "sourcePort",
        header: "SPT",
        cell: (info) => (
          <span className="font-mono text-[var(--text-secondary)] tabular-nums">
            {info.getValue() != null ? String(info.getValue()) : "—"}
          </span>
        ),
      },
      {
        accessorKey: "destIp",
        header: "Dest IP",
        cell: (info) => (
          <span className="font-mono text-[var(--text-secondary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "destPort",
        header: "DPT",
        cell: (info) => (
          <span className="font-mono text-[var(--accent)] tabular-nums">
            {info.getValue() != null ? String(info.getValue()) : "—"}
          </span>
        ),
      },
      {
        accessorKey: "protocol",
        header: "Proto",
        cell: (info) => <span className="font-mono">{String(info.getValue())}</span>,
      },
      {
        accessorKey: "interfaceIn",
        header: "Iface",
        cell: ({ row }) => (
          <span className="font-mono text-[var(--text-secondary)]">
            {row.original.interfaceIn ?? row.original.interfaceOut ?? "—"}
          </span>
        ),
      },
      {
        accessorKey: "repeatCount",
        header: "Count",
        cell: (info) => (
          <span className="font-mono text-[var(--text-primary)] tabular-nums">
            x{String(info.getValue())}
          </span>
        ),
      },
    ],
    []
  );

  const ipColumns = useMemo<ColumnDef<FirewallIpSummary, unknown>[]>(
    () => [
      {
        accessorKey: "sourceIp",
        header: "Source IP",
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="font-mono text-[var(--text-primary)]">{row.original.sourceIp}</span>
            {row.original.isBurst && <StatusBadge level="critical" label="BURST" />}
          </div>
        ),
      },
      {
        accessorKey: "blockCount",
        header: "Blocked",
        cell: (info) => (
          <span className="font-mono text-[var(--crit)] tabular-nums">
            {String(info.getValue())}
          </span>
        ),
      },
      {
        accessorKey: "allowCount",
        header: "Allowed",
        cell: (info) => (
          <span className="font-mono text-[var(--ok)] tabular-nums">
            {String(info.getValue())}
          </span>
        ),
      },
      {
        accessorKey: "topDestPorts",
        header: "Target Ports",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {row.original.topDestPorts.join(", ") || "—"}
          </span>
        ),
      },
      {
        accessorKey: "lastSeen",
        header: "Last Seen",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {formatDateTime(String(info.getValue()))}
          </span>
        ),
      },
    ],
    []
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          {embedded ? (
            <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
              Firewall Security &amp; UFW / Netfilter Monitoring
            </h2>
          ) : (
            <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              Firewall Security &amp; UFW / Netfilter Monitoring
            </h1>
          )}
          <p className="text-xs text-[var(--text-secondary)]">
            Real-time UFW, kernel netfilter, and nftables event parsing with 7-day SQLite history
          </p>
        </div>
        <StatusBadge level="ok" label="Read-Only Mode Enforced" />
      </div>

      {status?.permissionError && (
        <div className="flex items-center gap-2 rounded-md border border-[var(--warn-border)] bg-[var(--warn-soft)] p-3 text-xs text-[var(--text-primary)]">
          <Lock className="h-4 w-4 shrink-0 text-[var(--warn)]" />
          <span>{status.permissionError}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          title="Events (24h)"
          value={status ? String(status.events24h) : "—"}
          subtitle={status ? status.logPath : "/var/log/ufw.log"}
          icon={<Shield className="h-3.5 w-3.5 text-[var(--accent)]" />}
        />
        <MetricCard
          title="Blocked Attempts"
          value={status ? String(status.blocked24h) : "—"}
          subtitle="UFW BLOCK / DROP"
          status={(status?.blocked24h ?? 0) > 0 ? "warning" : "ok"}
          icon={<ShieldAlert className="h-3.5 w-3.5 text-[var(--crit)]" />}
        />
        <MetricCard
          title="Allowed Events"
          value={status ? String(status.allowed24h) : "—"}
          subtitle="Explicitly logged ALLOW"
          status="ok"
        />
        <MetricCard
          title="Blocking Bursts"
          value={status ? String(status.activeBurstIps.length) : "0"}
          subtitle={
            status?.activeBurstIps.length
              ? status.activeBurstIps.slice(0, 2).join(", ")
              : "No burst IPs"
          }
          status={(status?.activeBurstIps.length ?? 0) > 0 ? "critical" : "ok"}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Top Source IPs (BLOCK vs ALLOW)</CardTitle>
          </CardHeader>
          <CardContent>
            <FirewallBurstChart summaries={ipSummaries} height={240} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>IP Grouping &amp; Repeated Connection Attempts</CardTitle>
          </CardHeader>
          <CardContent>
            <DataTable columns={ipColumns} data={ipSummaries} pageSize={6} />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <CardTitle>Firewall Event Stream ({events.length})</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-52">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-secondary)]" />
              <Input
                data-sentinel-search="true"
                placeholder="Search IP, port, proto (/)"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && applyFilters()}
                className="pl-8"
              />
            </div>

            <Select value={actionFilter} onValueChange={setActionFilter}>
              <SelectTrigger className="w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Actions</SelectItem>
                <SelectItem value="BLOCK">BLOCK</SelectItem>
                <SelectItem value="ALLOW">ALLOW</SelectItem>
                <SelectItem value="AUDIT">AUDIT</SelectItem>
              </SelectContent>
            </Select>

            <Select value={String(hours)} onValueChange={(v) => setHours(Number(v))}>
              <SelectTrigger className="w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="1">1 Hour</SelectItem>
                <SelectItem value="24">24 Hours</SelectItem>
                <SelectItem value="168">7 Days</SelectItem>
              </SelectContent>
            </Select>

            <Button size="sm" variant="secondary" onClick={applyFilters}>
              Apply
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <DataTable columns={eventColumns} data={events} pageSize={15} globalFilter={search} />
        </CardContent>
      </Card>
    </div>
  );
}
