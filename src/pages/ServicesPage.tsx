import { useEffect, useState } from "react";
import { Activity, Layers, Plus, RefreshCw, Trash2 } from "lucide-react";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { formatBytes, formatBytesPerSec, formatDuration } from "@/lib/utils";
import { useFeature } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import { ServiceDetailPage } from "./ServiceDetailPage";

export function ServicesPage() {
  const enabled = useFeature("serviceMonitoring");
  const services = useSentinelStore((s) => s.services);
  const serviceCandidates = useSentinelStore((s) => s.serviceCandidates);
  const serviceDetail = useSentinelStore((s) => s.serviceDetail);
  const selectedServiceUnit = useSentinelStore((s) => s.selectedServiceUnit);
  const setSelectedServiceUnit = useSentinelStore((s) => s.setSelectedServiceUnit);
  const fetchServicesData = useSentinelStore((s) => s.fetchServicesData);
  const fetchServiceDetail = useSentinelStore((s) => s.fetchServiceDetail);
  const saveServiceTarget = useSentinelStore((s) => s.saveServiceTarget);
  const deleteServiceTarget = useSentinelStore((s) => s.deleteServiceTarget);

  const [newUnit, setNewUnit] = useState("");
  const [discoverFilter, setDiscoverFilter] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (enabled) {
      void fetchServicesData();
    }
  }, [enabled, fetchServicesData]);

  useEffect(() => {
    if (enabled && selectedServiceUnit) {
      void fetchServiceDetail(selectedServiceUnit);
    }
  }, [enabled, selectedServiceUnit, fetchServiceDetail]);

  const runningCount = services.filter((s) => s.activeState === "active").length;
  const failedCount = services.filter((s) => s.activeState === "failed").length;
  const totalRestarts = services.reduce((acc, s) => acc + s.restarts, 0);

  const handleAddUnit = async (unit: string) => {
    setFeedback(null);
    try {
      await saveServiceTarget(unit);
      setNewUnit("");
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <FeatureGate feature="serviceMonitoring">
      {selectedServiceUnit && serviceDetail ? (
        <ServiceDetailPage
          detail={serviceDetail}
          onBack={() => setSelectedServiceUnit(null)}
          onRefresh={() => void fetchServiceDetail(selectedServiceUnit)}
        />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
                Services
              </h1>
              <p className="text-xs text-[var(--text-secondary)]">
                Simple per-unit systemd &amp; cgroup v2 monitoring (active state, restarts, CPU, memory, I/O)
              </p>
            </div>
            <Button size="sm" variant="outline" onClick={() => void fetchServicesData()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <MetricCard
              title="Watched Services Active"
              value={`${runningCount} / ${services.length}`}
              status={failedCount > 0 ? "critical" : services.length > 0 ? "ok" : "neutral"}
              icon={<Layers className="h-3.5 w-3.5 text-[var(--accent)]" />}
            />
            <MetricCard
              title="Failed Units"
              value={String(failedCount)}
              status={failedCount > 0 ? "critical" : "ok"}
              icon={<Activity className="h-3.5 w-3.5 text-[var(--crit)]" />}
            />
            <MetricCard
              title="Cumulative Restarts"
              value={String(totalRestarts)}
              status={totalRestarts > 0 ? "warning" : "ok"}
              icon={<RefreshCw className="h-3.5 w-3.5 text-[var(--warn)]" />}
            />
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Monitored Services ({services.length})</CardTitle>
              <div className="flex items-center gap-2">
                <Input
                  value={newUnit}
                  onChange={(e) => setNewUnit(e.target.value)}
                  placeholder="nginx.service"
                  className="h-8 w-44 text-xs"
                />
                <Button
                  size="sm"
                  variant="signal"
                  disabled={!newUnit.trim()}
                  onClick={() => void handleAddUnit(newUnit.trim())}
                >
                  <Plus className="h-3.5 w-3.5" />
                  Watch Unit
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {feedback && (
                <div className="mb-3 rounded border border-[var(--crit-border)] bg-[var(--crit-soft)] px-3 py-1.5 text-xs text-[var(--crit)]">
                  {feedback}
                </div>
              )}
              {services.length === 0 ? (
                <div className="py-8 text-center text-xs text-[var(--text-secondary)]">
                  No watched units active yet. Add a `.service` unit above or pick from discovered units below.
                </div>
              ) : (
                <div className="overflow-x-auto text-xs">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-[var(--border)] text-left text-[11px] text-[var(--text-secondary)]">
                        <th className="py-2 pr-3 font-medium">Unit</th>
                        <th className="py-2 pr-3 font-medium">State</th>
                        <th className="py-2 pr-3 font-medium text-right">CPU %</th>
                        <th className="py-2 pr-3 font-medium text-right">Memory</th>
                        <th className="py-2 pr-3 font-medium text-right">I/O (R / W)</th>
                        <th className="py-2 pr-3 font-medium text-right">Restarts</th>
                        <th className="py-2 pr-3 font-medium text-right">Uptime</th>
                        <th className="py-2 text-right font-medium">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {services.map((s) => (
                        <tr
                          key={s.unit}
                          className="border-b border-[var(--border)] hover:bg-[var(--card-hover)]"
                        >
                          <td className="py-2 pr-3 font-mono font-semibold text-[var(--text-primary)]">
                            <button
                              type="button"
                              onClick={() => void fetchServiceDetail(s.unit)}
                              className="hover:text-[var(--accent)] hover:underline text-left"
                            >
                              {s.unit}
                            </button>
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge
                              level={
                                s.activeState === "active"
                                  ? "ok"
                                  : s.activeState === "failed"
                                    ? "critical"
                                    : "warning"
                              }
                              label={`${s.activeState} (${s.subState})`}
                            />
                          </td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums">
                            {s.cpuPercent != null ? `${s.cpuPercent.toFixed(1)}%` : "—"}
                          </td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums">
                            {s.memoryBytes != null ? formatBytes(s.memoryBytes) : "—"}
                          </td>
                          <td className="py-2 pr-3 text-right font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
                            {s.ioReadBps != null ? formatBytesPerSec(s.ioReadBps) : "—"} /{" "}
                            {s.ioWriteBps != null ? formatBytesPerSec(s.ioWriteBps) : "—"}
                          </td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums">
                            {s.restarts}
                          </td>
                          <td className="py-2 pr-3 text-right font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
                            {s.uptimeSecs != null ? formatDuration(s.uptimeSecs) : "—"}
                          </td>
                          <td className="py-2 text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => void fetchServiceDetail(s.unit)}
                              >
                                Inspect
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => void deleteServiceTarget(s.unit)}
                                title="Remove from watchlist"
                              >
                                <Trash2 className="h-3.5 w-3.5 text-[var(--crit)]" />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Discovered Systemd Services ({serviceCandidates.length})</CardTitle>
              <Input
                value={discoverFilter}
                onChange={(e) => setDiscoverFilter(e.target.value)}
                placeholder="Filter units..."
                className="h-8 w-44 text-xs"
              />
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3 max-h-64 overflow-y-auto text-xs">
                {serviceCandidates
                  .filter((cand) => {
                    const q = discoverFilter.trim().toLowerCase();
                    if (!q) return true;
                    return (
                      cand.unit.toLowerCase().includes(q) ||
                      cand.description.toLowerCase().includes(q)
                    );
                  })
                  .map((cand) => (
                  <div
                    key={cand.unit}
                    className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-2"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-[var(--text-primary)] truncate">
                        {cand.unit}
                      </div>
                      <div className="truncate text-[11px] text-[var(--text-secondary)]">
                        {cand.description || cand.activeState}
                      </div>
                    </div>
                    {cand.watched ? (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void deleteServiceTarget(cand.unit)}
                      >
                        Unwatch
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        onClick={() => void handleAddUnit(cand.unit)}
                      >
                        Watch
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </FeatureGate>
  );
}
