import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { BatteryCharging, Cpu, HardDrive, MemoryStick, Search, Thermometer } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { MetricCard } from "@/components/shared/MetricCard";
import { DataTable } from "@/components/shared/DataTable";
import { CpuMemoryChart } from "@/components/charts/CpuMemoryChart";
import { formatBytes, formatBytesPerSec } from "@/lib/utils";
import type { DiskInfo, ProcessInfo } from "@/types/telemetry";
import { useSentinelStore } from "@/store/useSentinelStore";

export function SystemPage() {
  const system = useSentinelStore((s) => s.system);
  const history = useSentinelStore((s) => s.history);
  const [procFilter, setProcFilter] = useState("");

  const m = system?.metrics;

  const diskColumns = useMemo<ColumnDef<DiskInfo, unknown>[]>(
    () => [
      {
        accessorKey: "mountPoint",
        header: "Mount",
        cell: (info) => (
          <span className="font-mono text-[var(--accent)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "device",
        header: "Device",
        cell: (info) => (
          <span className="font-mono text-[var(--text-secondary)]">{String(info.getValue())}</span>
        ),
      },
      { accessorKey: "fsType", header: "FS" },
      {
        accessorKey: "usagePct",
        header: "Space Used",
        cell: ({ row }) => (
          <span className="font-mono tabular-nums">
            {formatBytes(row.original.usedBytes)} / {formatBytes(row.original.totalBytes)} (
            {row.original.usagePct.toFixed(1)}%)
          </span>
        ),
      },
      {
        accessorKey: "inodeUsagePct",
        header: "Inodes",
        cell: ({ row }) => (
          <span
            className={`font-mono tabular-nums ${
              row.original.inodeUsagePct >= 90
                ? "text-[var(--crit)] font-semibold"
                : row.original.inodeUsagePct >= 80
                  ? "text-[var(--warn)]"
                  : "text-[var(--text-primary)]"
            }`}
          >
            {row.original.inodesUsed.toLocaleString()} / {row.original.inodesTotal.toLocaleString()} (
            {row.original.inodeUsagePct.toFixed(1)}%)
          </span>
        ),
      },
      {
        accessorKey: "readBytesPerSec",
        header: "Read / Write",
        cell: ({ row }) => (
          <span className="font-mono text-[var(--text-secondary)] tabular-nums">
            {formatBytesPerSec(row.original.readBytesPerSec)} /{" "}
            {formatBytesPerSec(row.original.writeBytesPerSec)}
          </span>
        ),
      },
    ],
    []
  );

  const procColumns = useMemo<ColumnDef<ProcessInfo, unknown>[]>(
    () => [
      {
        accessorKey: "pid",
        header: "PID",
        cell: (info) => (
          <span className="font-mono text-[var(--text-secondary)] tabular-nums">
            {String(info.getValue())}
          </span>
        ),
      },
      {
        accessorKey: "name",
        header: "Process",
        cell: (info) => (
          <span className="font-medium text-[var(--text-primary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "user",
        header: "User",
        cell: (info) => (
          <span className="font-mono text-[var(--text-secondary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "cpuPct",
        header: "CPU %",
        cell: ({ row }) => (
          <span className="font-mono text-[var(--accent)] tabular-nums">
            {row.original.cpuPct.toFixed(1)}%
          </span>
        ),
      },
      {
        accessorKey: "memoryBytes",
        header: "RSS Memory",
        cell: ({ row }) => (
          <span className="font-mono tabular-nums">{formatBytes(row.original.memoryBytes)}</span>
        ),
      },
      {
        accessorKey: "threads",
        header: "Threads",
        cell: (info) => <span className="font-mono tabular-nums">{String(info.getValue())}</span>,
      },
      {
        accessorKey: "status",
        header: "State",
        cell: (info) => (
          <span className="text-[var(--text-secondary)]">{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "cmd",
        header: "Command",
        cell: (info) => (
          <span className="block max-w-md truncate font-mono text-[11px] text-[var(--text-secondary)]">
            {String(info.getValue())}
          </span>
        ),
      },
    ],
    []
  );

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
          System Compute &amp; Storage
        </h1>
        <p className="text-xs text-[var(--text-secondary)]">
          {system
            ? `${system.host.cpuBrand} (${system.host.physicalCores} physical / ${system.host.logicalCores} logical cores) · Arch ${system.host.arch}`
            : "CPU, memory, temperature, disks, inodes, battery, and processes"}
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          title="CPU & Load Average"
          value={m ? `${m.cpuUsagePct.toFixed(1)}%` : "—"}
          subtitle={
            m
              ? `1m ${m.loadAvg1m.toFixed(2)} · 5m ${m.loadAvg5m.toFixed(2)} · 15m ${m.loadAvg15m.toFixed(2)}`
              : undefined
          }
          progressPct={m?.cpuUsagePct}
          icon={<Cpu className="h-3.5 w-3.5 text-[var(--accent)]" />}
        />
        <MetricCard
          title="CPU Temperature"
          value={m?.cpuTempCelsius != null ? `${m.cpuTempCelsius.toFixed(1)} °C` : "N/A"}
          subtitle={m?.cpuTempCelsius != null ? "Thermal sysfs sensor" : "No thermal zone detected"}
          status={
            m?.cpuTempCelsius == null
              ? "neutral"
              : m.cpuTempCelsius >= 90
                ? "critical"
                : m.cpuTempCelsius >= 78
                  ? "warning"
                  : "ok"
          }
          icon={<Thermometer className="h-3.5 w-3.5 text-[var(--warn)]" />}
        />
        <MetricCard
          title="RAM & Swap"
          value={m ? `${formatBytes(m.ramUsedBytes)}` : "—"}
          subtitle={
            m
              ? `Swap ${formatBytes(m.swapUsedBytes)} / ${formatBytes(m.swapTotalBytes)} (${m.swapUsagePct.toFixed(1)}%)`
              : undefined
          }
          progressPct={m?.ramUsagePct}
          icon={<MemoryStick className="h-3.5 w-3.5 text-[var(--ok)]" />}
        />
        <MetricCard
          title="Battery & Power"
          value={m?.battery?.present ? `${m.battery.percentage.toFixed(0)}%` : "AC / Desktop"}
          subtitle={
            m?.battery?.present
              ? `${m.battery.state}${m.battery.energyRateWatts != null ? ` · ${m.battery.energyRateWatts.toFixed(1)}W` : ""}`
              : "No battery present"
          }
          progressPct={m?.battery?.present ? m.battery.percentage : undefined}
          icon={<BatteryCharging className="h-3.5 w-3.5 text-[var(--ok)]" />}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>CPU &amp; Memory History</CardTitle>
          </CardHeader>
          <CardContent>
            <CpuMemoryChart data={history} height={220} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Per-Core CPU Utilization</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-2 max-h-[252px] overflow-y-auto">
            {(m?.cpuPerCorePct ?? []).map((pct, idx) => (
              <div
                key={idx}
                className="rounded border border-[var(--border)] bg-[var(--bg)] p-2"
              >
                <div className="flex justify-between text-[11px] text-[var(--text-secondary)]">
                  <span className="font-mono">CPU {idx}</span>
                  <span className="font-mono text-[var(--text-primary)] tabular-nums">
                    {pct.toFixed(0)}%
                  </span>
                </div>
                <div className="mt-1 h-1.5 w-full rounded-full bg-[var(--bg-elevated)]">
                  <div
                    className={`h-full rounded-full ${
                      pct >= 90
                        ? "bg-[var(--crit)]"
                        : pct >= 75
                          ? "bg-[var(--warn)]"
                          : "bg-[var(--accent)]"
                    }`}
                    style={{ width: `${Math.min(100, pct)}%` }}
                  />
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <HardDrive className="h-3.5 w-3.5 text-[var(--warn)]" />
            Filesystems, Inode Usage &amp; Disk I/O
          </CardTitle>
        </CardHeader>
        <CardContent>
          <DataTable columns={diskColumns} data={system?.disks ?? []} pageSize={8} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Top Processes ({system?.topProcesses.length ?? 0})</CardTitle>
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-secondary)]" />
            <Input
              data-sentinel-search="true"
              placeholder="Filter processes (/)"
              value={procFilter}
              onChange={(e) => setProcFilter(e.target.value)}
              className="pl-8"
            />
          </div>
        </CardHeader>
        <CardContent>
          <DataTable
            columns={procColumns}
            data={system?.topProcesses ?? []}
            globalFilter={procFilter}
            pageSize={12}
          />
        </CardContent>
      </Card>
    </div>
  );
}
