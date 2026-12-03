import { useEffect } from "react";
import {
  Activity,
  Clock,
  Copy,
  Play,
  ShieldAlert,
  ShieldCheck,
  Square,
  Wrench,
} from "lucide-react";
import { AvScanPanel } from "@/components/security/AvScanPanel";
import { CveRecommendationsTable } from "@/components/security/CveRecommendationsTable";
import { ScanScheduleCard } from "@/components/security/ScanScheduleCard";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/utils";
import { useSkopraStore } from "@/store/useSkopraStore";

export function SecurityPage() {
  const overview = useSkopraStore((s) => s.securityOverview);
  const scanProgress = useSkopraStore((s) => s.scanProgress);
  const scanBusy = useSkopraStore((s) => s.scanBusy);
  const fetchSecurityOverview = useSkopraStore((s) => s.fetchSecurityOverview);
  const triggerSecurityScan = useSkopraStore((s) => s.triggerSecurityScan);
  const cancelSecurityScan = useSkopraStore((s) => s.cancelSecurityScan);
  const quarantineAvFinding = useSkopraStore((s) => s.quarantineAvFinding);
  const applyCveFix = useSkopraStore((s) => s.applyCveFix);

  useEffect(() => {
    void fetchSecurityOverview();
  }, [fetchSecurityOverview]);

  const activeThreats =
    overview?.avFindings.filter((f) => !f.quarantined).length ?? 0;
  const cveFixable = overview?.cveFixableCount ?? 0;
  const cveCritical = overview?.cveCriticalCount ?? 0;
  const clam = overview?.clamav;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
            Security, Antivirus &amp; CVE Scanner
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            ClamAV + Skopra Native Heuristic Engine, scheduled threat monitoring, quarantine vault, and CVE fix recommendations
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scanBusy ? (
            <Button
              size="sm"
              variant="destructive"
              onClick={() => void cancelSecurityScan()}
              data-testid="cancel-security-scan-btn"
            >
              <Square className="h-3.5 w-3.5" />
              Cancel Scan
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void triggerSecurityScan("cve_only")}
                data-testid="run-cve-only-btn"
              >
                <Wrench className="h-3.5 w-3.5" />
                Audit CVEs
              </Button>
              <Button
                size="sm"
                variant="signal"
                onClick={() => void triggerSecurityScan("full")}
                data-testid="run-full-scan-btn"
              >
                <Play className="h-3.5 w-3.5" />
                Run Full Scan
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Live Progress Banner */}
      {(scanBusy || scanProgress?.active) && (
        <div
          data-testid="security-scan-progress"
          className="rounded-lg border border-[var(--accent)] bg-[var(--accent-soft)] p-3 text-xs space-y-1.5"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Activity className="h-3.5 w-3.5 text-[var(--accent)] animate-pulse" />
              Running security scan ({scanProgress?.stage ?? "scanning"})...
            </span>
            <span className="font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
              {scanProgress?.filesScanned ?? 0} files · {scanProgress?.threatsFound ?? 0} threats
            </span>
          </div>
          {scanProgress?.currentPath && (
            <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
              {scanProgress.currentPath}
            </div>
          )}
        </div>
      )}

      {/* ClamAV Availability / Optional Install Notice */}
      {clam && !clam.installed && (
        <div
          data-testid="clamav-setup-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border)] bg-[var(--card)] px-4 py-3 text-xs"
        >
          <div className="space-y-0.5 min-w-0">
            <div className="font-semibold text-[var(--text-primary)]">
              ClamAV CLI not installed — Skopra Native Heuristic Engine active
            </div>
            <p className="text-[var(--text-secondary)]">
              EICAR signatures, anomalous ELF drops in temp paths, cryptominer/reverse-shell scripts, ld.so.preload &amp; autostart persistence checks work automatically. Install ClamAV for full signature coverage:
            </p>
            <code className="block truncate font-mono text-[11px] text-[var(--accent)]">
              {clam.setupCommand}
            </code>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void navigator.clipboard?.writeText(clam.setupCommand)}
          >
            <Copy className="h-3.5 w-3.5" />
            Copy Install Cmd
          </Button>
        </div>
      )}

      {/* Top 4 KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          title="Antivirus Engines"
          value={clam?.installed ? (clam.clamdRunning ? "ClamAV + Native" : "ClamAV CLI + Native") : "Native Engine"}
          subtitle={
            clam?.installed
              ? `Sig: ${clam.signatureVersion ?? "installed"}`
              : "Install ClamAV for 8M+ signatures"
          }
          status={clam?.installed ? "ok" : "warning"}
          icon={<ShieldCheck className="h-3.5 w-3.5 text-[var(--ok)]" />}
        />
        <MetricCard
          title="Active AV Threats"
          value={String(activeThreats)}
          subtitle={`${overview?.avFindings.length ?? 0} total historical findings`}
          status={activeThreats > 0 ? "critical" : "ok"}
          icon={<ShieldAlert className="h-3.5 w-3.5 text-[var(--crit)]" />}
        />
        <MetricCard
          title="Fixable CVEs"
          value={String(cveFixable)}
          subtitle={`${cveCritical} critical/high severity`}
          status={cveCritical > 0 ? "critical" : cveFixable > 0 ? "warning" : "ok"}
          icon={<Wrench className="h-3.5 w-3.5 text-[var(--warn)]" />}
        />
        <MetricCard
          title="Schedule"
          value={overview?.scheduleEnabled ? overview.scheduleMode.toUpperCase() : "PAUSED"}
          subtitle={
            overview?.nextRunAt
              ? `Next: ${formatDateTime(overview.nextRunAt)}`
              : overview?.lastRun
                ? `Last: ${formatDateTime(overview.lastRun.startedAt)}`
                : "Not scheduled"
          }
          status={overview?.scheduleEnabled ? "ok" : "neutral"}
          icon={<Clock className="h-3.5 w-3.5 text-[var(--info)]" />}
        />
      </div>

      {/* Antivirus Threat Findings + Quarantine */}
      <AvScanPanel
        findings={overview?.avFindings ?? []}
        onQuarantine={quarantineAvFinding}
      />

      {/* CVE & Patch Recommendations */}
      <CveRecommendationsTable
        cves={overview?.cveFindings ?? []}
        onApplyFix={applyCveFix}
      />

      {/* Schedule Config + Scan Run Audit Trail */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-6">
          <ScanScheduleCard />
        </div>
        <div className="xl:col-span-6">
          <Card>
            <CardHeader>
              <CardTitle>Recent Scan History ({overview?.recentRuns.length ?? 0})</CardTitle>
              <StatusBadge level="muted" label="SQLite" />
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {(overview?.recentRuns.length ?? 0) === 0 ? (
                <div className="py-8 text-center text-[var(--text-secondary)]">
                  No scans recorded yet. Click Run Full Scan above to start your first inspection.
                </div>
              ) : (
                overview?.recentRuns.map((run) => (
                  <div
                    key={run.id}
                    className="flex flex-wrap items-start justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] p-2.5"
                  >
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge
                          level={
                            run.status === "completed"
                              ? "ok"
                              : run.status === "running"
                                ? "info"
                                : "warning"
                          }
                          label={run.status.toUpperCase()}
                        />
                        <span className="font-mono text-[11px] font-semibold text-[var(--text-primary)]">
                          {run.engine}
                        </span>
                        <span className="text-[11px] text-[var(--text-muted)]">
                          ({run.trigger})
                        </span>
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)]">
                        {run.summary}
                      </div>
                    </div>
                    <span className="font-mono text-[10px] text-[var(--text-muted)] shrink-0">
                      {formatDateTime(run.startedAt)}
                    </span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
