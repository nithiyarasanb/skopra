import { useEffect, useState } from "react";
import { Activity, AlertTriangle, Globe, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FirewallFacetsRail } from "@/components/firewall/FirewallFacetsRail";
import { FirewallLogRows } from "@/components/firewall/FirewallLogRows";
import { FirewallQueryBar } from "@/components/firewall/FirewallQueryBar";
import { FirewallTimeHistogram } from "@/components/firewall/FirewallTimeHistogram";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { skopraApi } from "@/lib/tauri";
import { useFeature } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";

function appendLogqlExpr(current: string, expr: string): string {
  const clean = current.trim();
  if (!clean) return expr;
  if (clean.includes(expr)) return clean;
  return `${clean} ${expr}`;
}

export function FirewallPage({ embedded = false }: { embedded?: boolean }) {
  const status = useSkopraStore((s) => s.firewallStatus);
  const summaries = useSkopraStore((s) => s.firewallIpSummaries);
  const query = useSkopraStore((s) => s.firewallQuery);
  const hours = useSkopraStore((s) => s.firewallQueryHours);
  const result = useSkopraStore((s) => s.firewallQueryResult);
  const loading = useSkopraStore((s) => s.firewallQueryLoading);
  const legacyEvents = useSkopraStore((s) => s.firewallEvents);
  const setFirewallQuery = useSkopraStore((s) => s.setFirewallQuery);
  const setFirewallQueryHours = useSkopraStore((s) => s.setFirewallQueryHours);
  const queryFirewallExplorer = useSkopraStore((s) => s.queryFirewallExplorer);
  const exportFirewallLogs = useSkopraStore((s) => s.exportFirewallLogs);
  const openIpLookup = useSkopraStore((s) => s.openIpLookup);
  const pushToast = useSkopraStore((s) => s.pushToast);

  const dashboardsOn = useFeature("dashboards");
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    void queryFirewallExplorer({ query, hours });
  }, []);

  const displayedEvents = result ? result.events : legacyEvents;
  const histogram = result?.histogram ?? [];
  const facets = result?.facets ?? {
    actions: [],
    protocols: [],
    destPorts: [],
    sourceIps: [],
    countries: [],
    asns: [],
    interfaces: [],
    tcpFlags: [],
  };

  const handleAppendFilter = (expr: string) => {
    const next = appendLogqlExpr(query, expr);
    setFirewallQuery(next);
    void queryFirewallExplorer({ query: next, hours });
  };

  const handleExport = async (format: "json" | "csv" | "log", targetPath: string) => {
    setFeedback(null);
    try {
      const saved = await exportFirewallLogs({ query, hours, format, targetPath });
      setFeedback(`Exported ${format.toUpperCase()} query results cleanly to ${saved}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePinToDashboard = async () => {
    try {
      const list = await skopraApi.listDashboards();
      const target = list.find((d) => !d.builtin) ?? list[0];
      if (!target) {
        setFeedback("No dashboard available to pin panel.");
        return;
      }
      const nextPanel = {
        id: `fw-pin-${Date.now()}`,
        title: query.trim() ? `Firewall: ${query.trim().slice(0, 32)}` : "Firewall Traffic Volume",
        panelType: "bar" as const,
        x: 0,
        y: target.panels.reduce((acc, p) => Math.max(acc, p.y + p.h), 0),
        w: 6,
        h: 4,
        unit: "events",
        queries: [{ metric: "firewall_blocked_events", labels: {}, alias: "Blocked" }],
        thresholds: [],
      };
      await skopraApi.saveDashboard({
        ...target,
        panels: [...target.panels, nextPanel],
      });
      pushToast({
        category: "firewall",
        severity: "info",
        title: "Pinned to Dashboard",
        body: `Added Firewall volume panel to "${target.title}".`,
        target: "/dashboards",
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  const burstCount = summaries.filter((s) => s.isBurst).length;

  return (
    <div className="space-y-4">
      {!embedded && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              Firewall Log Explorer
            </h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Grafana-style queryable netfilter/UFW + kernel journal explorer with cached PTR, ASN &amp; GeoIP lookup
            </p>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge
              level={status?.readOnlyMode ? "ok" : "warning"}
              label={status?.readOnlyMode ? "Read-Only Mode" : "Custom"}
            />
            <StatusBadge
              level={status?.ufwActive ? "ok" : status?.ufwActive === false ? "warning" : "muted"}
              label={
                status?.ufwActive === true
                  ? "UFW Active"
                  : status?.ufwActive === false
                    ? "UFW Inactive"
                    : "UFW Status N/A"
              }
            />
          </div>
        </div>
      )}

      {status?.permissionError && (
        <div className="rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] p-3 text-xs text-[var(--text-primary)] flex items-start gap-2.5">
          <Lock className="h-4 w-4 shrink-0 text-[var(--warn)] mt-0.5" />
          <div>
            <div className="font-semibold">Limited Access to {status.logPath}</div>
            <div className="mt-1 text-[var(--text-secondary)]">{status.permissionError}</div>
            <div className="mt-1 font-mono text-[11px] text-[var(--text-primary)]">
              Tip: Kernel netfilter events from <code>journalctl -k</code> still stream when your user is in the <code>systemd-journal</code> or <code>adm</code> group.
            </div>
          </div>
        </div>
      )}

      {feedback && (
        <div className="rounded-md border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-xs text-[var(--text-primary)]">
          {feedback}
        </div>
      )}

      {/* Compact KPI Row */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          title="Events (24h)"
          value={String(status?.events24h ?? result?.totalMatched ?? 0)}
          subtitle={`ufw.log + kernel journal`}
          status="neutral"
          icon={<Activity className="h-3.5 w-3.5 text-[var(--info)]" />}
        />
        <MetricCard
          title="Blocked (24h)"
          value={String(status?.blocked24h ?? 0)}
          subtitle="DROP / BLOCK actions"
          status={(status?.blocked24h ?? 0) > 0 ? "warning" : "ok"}
          icon={<ShieldAlert className="h-3.5 w-3.5 text-[var(--crit)]" />}
        />
        <MetricCard
          title="Allowed (24h)"
          value={String(status?.allowed24h ?? 0)}
          subtitle="Permitted connections"
          status="ok"
          icon={<ShieldCheck className="h-3.5 w-3.5 text-[var(--ok)]" />}
        />
        <MetricCard
          title="Active Bursts"
          value={String(burstCount)}
          subtitle={`${summaries.length} distinct source IPs`}
          status={burstCount > 0 ? "critical" : "ok"}
          icon={<AlertTriangle className="h-3.5 w-3.5 text-[var(--warn)]" />}
        />
      </div>

      {/* Grafana Explore Query Bar */}
      <FirewallQueryBar
        query={query}
        hours={hours}
        loading={loading}
        queryError={result?.queryError ?? null}
        totalMatched={result?.totalMatched ?? displayedEvents.length}
        onQueryChange={setFirewallQuery}
        onHoursChange={setFirewallQueryHours}
        onRun={(q, h) => void queryFirewallExplorer({ query: q ?? query, hours: h ?? hours })}
        onExport={handleExport}
        canPin={dashboardsOn}
        onPinToDashboard={() => void handlePinToDashboard()}
      />

      {/* Volume Histogram */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Firewall Log Volume Histogram
          </CardTitle>
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {histogram.length} buckets
          </span>
        </CardHeader>
        <CardContent>
          <FirewallTimeHistogram buckets={histogram} height={145} />
        </CardContent>
      </Card>

      {/* Explore Split Pane: Facets Rail + Stream Rows & Burst Watchlist */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-3">
          <FirewallFacetsRail
            facets={facets}
            onAppendFilter={handleAppendFilter}
            onLookupIp={(ip) => void openIpLookup(ip)}
          />

          <Card>
            <CardHeader>
              <CardTitle>Top Source IPs (24h)</CardTitle>
              <span className="text-[11px] text-[var(--text-muted)]">{summaries.length}</span>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {summaries.length === 0 ? (
                <div className="py-4 text-center text-[var(--text-secondary)]">
                  No active source IP groups yet.
                </div>
              ) : (
                summaries.slice(0, 8).map((s) => (
                  <div
                    key={s.sourceIp}
                    className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5"
                  >
                    <button
                      type="button"
                      onClick={() => void openIpLookup(s.sourceIp)}
                      className="inline-flex items-center gap-1 truncate font-mono text-[11px] text-[var(--accent)] hover:underline"
                      title="Inspect IP Lookup"
                    >
                      <Globe className="h-3 w-3 shrink-0" />
                      <span className="truncate">{s.sourceIp}</span>
                    </button>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="font-mono text-[10px] text-[var(--crit)]">
                        {s.blockCount} blk
                      </span>
                      {s.isBurst && <StatusBadge level="critical" label="BURST" />}
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>

        <div className="xl:col-span-9">
          <FirewallLogRows
            events={displayedEvents}
            onAppendFilter={handleAppendFilter}
            onLookupIp={(ip) => void openIpLookup(ip)}
          />
        </div>
      </div>
    </div>
  );
}
