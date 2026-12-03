import { useState } from "react";
import { ArrowUpRight, Bell, Cpu, Globe, HardDrive, Layers, MemoryStick, Network, Shield, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { CpuMemoryChart } from "@/components/charts/CpuMemoryChart";
import { NetworkDiskChart } from "@/components/charts/NetworkDiskChart";
import { formatBytes, formatBytesPerSec, formatTimestamp } from "@/lib/utils";
import { useFeature } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";
import type { AlertRecord } from "@/types/telemetry";

function formatShortBytesPair(used: number, total: number): string {
  return `${formatBytes(used)} / ${formatBytes(total)}`;
}

export function OverviewPage() {
  const system = useSkopraStore((s) => s.system);
  const history = useSkopraStore((s) => s.history);
  const network = useSkopraStore((s) => s.network);
  const dns = useSkopraStore((s) => s.dns);
  const firewallStatus = useSkopraStore((s) => s.firewallStatus);
  const services = useSkopraStore((s) => s.services);
  const securityOverview = useSkopraStore((s) => s.securityOverview);
  const alerts = useSkopraStore((s) => s.alerts);
  const config = useSkopraStore((s) => s.config);
  const setActiveSection = useSkopraStore((s) => s.setActiveSection);
  const setNetworkingTab = useSkopraStore((s) => s.setNetworkingTab);
  const navigateTarget = useSkopraStore((s) => s.navigateTarget);
  const acknowledgeAlert = useSkopraStore((s) => s.acknowledgeAlert);
  const dismissNewFeaturesNotice = useSkopraStore((s) => s.dismissNewFeaturesNotice);

  const [chartMode, setChartMode] = useState<"compute" | "io">("compute");

  const firewallOn = useFeature("firewallMonitor");
  const dnsOn = useFeature("dnsDiagnostics");
  const servicesOn = useFeature("serviceMonitoring");
  const securityOn = useFeature("securityScanner");

  const m = system?.metrics;
  const rootDisk =
    system?.disks.find((d) => d.mountPoint === "/") ?? system?.disks[0] ?? null;
  const maxDiskPct = rootDisk?.usagePct ?? 0;
  const activeAlerts = alerts.filter((a) => a.state === "active");
  const critCount = activeAlerts.filter((a) => a.severity === "critical").length;
  const warnCount = activeAlerts.filter((a) => a.severity === "warning").length;

  const cpuStatus = !m
    ? "neutral"
    : m.cpuUsagePct >= 95
      ? "critical"
      : m.cpuUsagePct >= 80
        ? "warning"
        : "ok";
  const ramStatus = !m
    ? "neutral"
    : m.ramUsagePct >= 95
      ? "critical"
      : m.ramUsagePct >= 80
        ? "warning"
        : "ok";
  const diskStatus = !rootDisk
    ? "neutral"
    : maxDiskPct >= 95
      ? "critical"
      : maxDiskPct >= 85
        ? "warning"
        : "ok";
  const alertsStatus = critCount > 0 ? "critical" : warnCount > 0 ? "warning" : "ok";

  const openAlertContext = (alert: AlertRecord) => {
    const cat = alert.category.toLowerCase();
    if (cat === "docker") {
      navigateTarget(`/docker?container=${encodeURIComponent(alert.source)}`, alert.source);
    } else if (cat.includes("service")) {
      navigateTarget(`/services/${encodeURIComponent(alert.source)}`, alert.source);
    } else if (cat === "vpn" || cat === "wifi" || cat === "network") {
      setNetworkingTab("vpn");
      setActiveSection("network");
    } else if (cat.includes("firewall")) {
      setNetworkingTab("firewall");
      setActiveSection("network");
    } else if (cat === "dns") {
      setNetworkingTab("dns");
      setActiveSection("network");
    } else {
      setActiveSection("logs");
    }
  };

  // Build service timeline rows from watched services or network daemon units cleanly
  const serviceRows =
    services.length > 0
      ? services.slice(0, 6).map((s) => ({
          unit: s.unit,
          activeState: s.activeState,
          subState: s.subState,
        }))
      : [
          {
            unit: "NetworkManager",
            activeState: network?.nmConnectivity === "full" ? "active" : "inactive",
            subState: network?.nmConnectivity ?? "unknown",
          },
          ...(network?.vpnConnections ?? []).slice(0, 2).map((v) => ({
            unit: v.serviceUnit ?? v.name,
            activeState: v.state.toLowerCase() === "connected" ? "active" : v.state.toLowerCase() === "error" ? "failed" : "inactive",
            subState: v.state,
          })),
        ];

  return (
    <div className="space-y-4">
      {config && !config.newFeaturesNoticeSeen && (
        <div
          data-testid="new-features-notice"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border)] bg-[var(--card)] px-4 py-2.5 text-xs"
        >
          <div className="min-w-0">
            <span className="font-semibold text-[var(--text-primary)]">Modular Skopra features: </span>
            <span className="text-[var(--text-secondary)]">
              Docker Logs, VPN Manager, Service Monitoring, and Dashboards can be toggled anytime in Settings.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button size="sm" variant="signal" onClick={() => setActiveSection("settings")}>
              Configure Features
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void dismissNewFeaturesNotice()}
            >
              Dismiss
            </Button>
          </div>
        </div>
      )}

      {/* Band 1: Exact 5-KPI Top Row matching Skopra PDF Page 3 */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <MetricCard
          title="CPU"
          value={m ? `${m.cpuUsagePct.toFixed(0)}%` : "—"}
          subtitle={
            m
              ? `${system?.host.logicalCores ?? 0} cores · load ${m.loadAvg1m.toFixed(2)}`
              : "Sampling..."
          }
          status={cpuStatus}
          progressPct={m?.cpuUsagePct}
          icon={<Cpu className="h-3.5 w-3.5 text-[var(--accent)]" />}
        />

        <MetricCard
          title="Memory"
          value={m ? `${m.ramUsagePct.toFixed(0)}%` : "—"}
          subtitle={m ? formatShortBytesPair(m.ramUsedBytes, m.ramTotalBytes) : "Sampling..."}
          status={ramStatus}
          progressPct={m?.ramUsagePct}
          icon={<MemoryStick className="h-3.5 w-3.5 text-[var(--cta)]" />}
        />

        <MetricCard
          title="Disk /"
          value={rootDisk ? `${maxDiskPct.toFixed(0)}%` : "—"}
          subtitle={
            rootDisk ? formatShortBytesPair(rootDisk.usedBytes, rootDisk.totalBytes) : "Sampling..."
          }
          status={diskStatus}
          progressPct={maxDiskPct}
          icon={<HardDrive className="h-3.5 w-3.5 text-[var(--warn)]" />}
        />

        <MetricCard
          title="Network"
          value={m ? formatBytesPerSec(m.rxBytesPerSec + m.txBytesPerSec) : "—"}
          subtitle={
            m
              ? `RX ${formatBytesPerSec(m.rxBytesPerSec)} · TX ${formatBytesPerSec(m.txBytesPerSec)}`
              : "Sampling..."
          }
          status="neutral"
          icon={<Network className="h-3.5 w-3.5 text-[var(--info)]" />}
        />

        <button
          type="button"
          onClick={() => setActiveSection("alerts")}
          className="col-span-2 text-left lg:col-span-1"
        >
          <MetricCard
            title="Open Alerts"
            value={String(activeAlerts.length)}
            subtitle={`${critCount} crit · ${warnCount} warn`}
            status={alertsStatus}
            icon={<Bell className="h-3.5 w-3.5 text-[var(--warn)]" />}
          />
        </button>
      </div>

      {/* Band 2: 8-col CPU and memory chart | 4-col Active alerts */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader className="flex-wrap gap-2">
            <CardTitle>
              {chartMode === "compute" ? "CPU and memory" : "Network and disk throughput"}
            </CardTitle>
            <div className="flex items-center gap-2">
              <div className="inline-flex rounded border border-[var(--border)] bg-[var(--bg)] p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setChartMode("compute")}
                  className={`rounded px-2 py-0.5 transition-colors ${
                    chartMode === "compute"
                      ? "bg-[var(--card)] font-medium text-[var(--text-primary)]"
                      : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  CPU &amp; Mem
                </button>
                <button
                  type="button"
                  onClick={() => setChartMode("io")}
                  className={`rounded px-2 py-0.5 transition-colors ${
                    chartMode === "io"
                      ? "bg-[var(--card)] font-medium text-[var(--text-primary)]"
                      : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  Net &amp; Disk
                </button>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums">
                {history.length} samples
              </span>
            </div>
          </CardHeader>
          <CardContent>
            {chartMode === "compute" ? (
              <CpuMemoryChart data={history} height={245} />
            ) : (
              <NetworkDiskChart data={history} height={245} />
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-4">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              Active alerts
            </CardTitle>
            <Button variant="ghost" size="sm" onClick={() => setActiveSection("alerts")}>
              All ({activeAlerts.length})
            </Button>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {activeAlerts.length === 0 ? (
              <div className="py-12 text-center text-xs text-[var(--text-secondary)]">
                No active alerts. All monitored thresholds are healthy.
              </div>
            ) : (
              activeAlerts.slice(0, 4).map((alert) => {
                const isCrit = alert.severity === "critical";
                const isWarn = alert.severity === "warning";
                return (
                  <div
                    key={alert.id}
                    className="rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] p-3 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          aria-hidden="true"
                          className={`h-2 w-2 shrink-0 ${
                            isCrit
                              ? "rounded-xs bg-[var(--crit)]"
                              : isWarn
                                ? "rounded-full bg-[var(--warn)]"
                                : "rounded-full bg-[var(--info)]"
                          }`}
                        />
                        <span className="truncate text-xs font-semibold text-[var(--text-primary)]">
                          {alert.title}
                        </span>
                      </div>
                      <span className="font-mono text-[10px] text-[var(--text-muted)] shrink-0 tabular-nums">
                        {formatTimestamp(alert.lastTriggeredAt)}
                      </span>
                    </div>
                    <p className="text-[11px] text-[var(--text-secondary)] line-clamp-2">
                      {alert.message}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-6 px-2 text-[11px]"
                        onClick={() => openAlertContext(alert)}
                      >
                        {alert.category === "Docker" ? "Open logs" : "Open"}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2 text-[11px]"
                        onClick={() => void acknowledgeAlert(alert.id)}
                      >
                        Acknowledge
                      </Button>
                    </div>
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>
      </div>

      {/* Band 3: Full-Width Service State Timeline matching Skopra PDF Page 3 */}
      <Card data-testid="overview-service-state-card">
        <CardHeader className="flex-wrap gap-2">
          <CardTitle className="flex items-center gap-2">
            Service state
          </CardTitle>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-xs bg-[var(--crit)]" aria-hidden="true" />
              failed
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[var(--ok)]" aria-hidden="true" />
              active
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full border border-[var(--text-muted)]" aria-hidden="true" />
              inactive
            </span>
            {servicesOn ? (
              <Button variant="ghost" size="sm" onClick={() => setActiveSection("services")}>
                Inspect services
              </Button>
            ) : (
              <Button variant="ghost" size="sm" onClick={() => setActiveSection("settings")}>
                Enable Service Monitoring
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {serviceRows.length === 0 ? (
            <div className="py-4 text-center text-xs text-[var(--text-secondary)]">
              No systemd units monitored yet. Enable Service Monitoring in Settings to track unit states.
            </div>
          ) : (
            serviceRows.map((svc) => {
              const isFailed = svc.activeState === "failed";
              const isActive = svc.activeState === "active";
              return (
                <div key={svc.unit} className="grid grid-cols-12 items-center gap-3 text-xs">
                  <span className="col-span-4 truncate font-mono text-[var(--text-primary)] sm:col-span-3">
                    {svc.unit}
                  </span>
                  <div className="col-span-6 h-2.5 overflow-hidden rounded bg-[var(--bg)] sm:col-span-7">
                    <div
                      className={`h-full rounded ${
                        isFailed
                          ? "bg-[var(--crit)]"
                          : isActive
                            ? "bg-[var(--ok)]"
                            : "bg-[var(--text-muted)]/40"
                      }`}
                      style={{ width: "100%" }}
                    />
                  </div>
                  <div className="col-span-2 flex justify-end">
                    <StatusBadge
                      level={isFailed ? "critical" : isActive ? "ok" : "muted"}
                      label={svc.activeState}
                    />
                  </div>
                </div>
              );
            })
          )}

          {/* Compact single-line quick module links */}
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-2.5 text-[11px] text-[var(--text-secondary)]">
            <div className="flex flex-wrap items-center gap-3">
              {firewallOn && (
                <button
                  type="button"
                  onClick={() => {
                    setNetworkingTab("firewall");
                    setActiveSection("network");
                  }}
                  className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                >
                  <Shield className="h-3 w-3 text-[var(--crit)]" />
                  <span>Firewall: {firewallStatus?.blocked24h ?? 0} blocked (24h)</span>
                  <ArrowUpRight className="h-3 w-3" />
                </button>
              )}
              {dnsOn && (
                <button
                  type="button"
                  onClick={() => {
                    setNetworkingTab("dns");
                    setActiveSection("network");
                  }}
                  className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                >
                  <Globe className="h-3 w-3 text-[var(--info)]" />
                  <span>
                    DNS: {dns ? (dns.dnsHealthy ? "Healthy" : dns.suspectedCause) : "Checking"}
                  </span>
                  <ArrowUpRight className="h-3 w-3" />
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setNetworkingTab("flow");
                  setActiveSection("network");
                }}
                className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
              >
                <Layers className="h-3 w-3 text-[var(--accent)]" />
                <span>Service Map</span>
                <ArrowUpRight className="h-3 w-3" />
              </button>
              {securityOn && (
                <button
                  type="button"
                  onClick={() => setActiveSection("security")}
                  className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                >
                  <ShieldCheck className="h-3 w-3 text-[var(--ok)]" />
                  <span>
                    Security:{" "}
                    {securityOverview
                      ? `${securityOverview.avFindings.filter((f) => !f.quarantined).length} threats · ${securityOverview.cveFixableCount} fixable CVEs`
                      : "Active"}
                  </span>
                  <ArrowUpRight className="h-3 w-3" />
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => setActiveSection("system")}
              className="font-mono text-[var(--accent)] hover:underline"
            >
              {m ? `${m.processCount} processes · Storage details →` : "System details →"}
            </button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
