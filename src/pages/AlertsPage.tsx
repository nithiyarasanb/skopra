import { useMemo, useState } from "react";
import { Bell, CheckCircle2, CheckSquare } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { StatusBadge, severityToLevel } from "@/components/shared/StatusBadge";
import { formatDateTime } from "@/lib/utils";
import { useSentinelStore } from "@/store/useSentinelStore";

export function AlertsPage() {
  const alerts = useSentinelStore((s) => s.alerts);
  const lastNotificationTest = useSentinelStore((s) => s.lastNotificationTest);
  const acknowledgeAlert = useSentinelStore((s) => s.acknowledgeAlert);
  const resolveAlert = useSentinelStore((s) => s.resolveAlert);
  const sendTestNotification = useSentinelStore((s) => s.sendTestNotification);

  const [tab, setTab] = useState<"all" | "active" | "acknowledged" | "resolved">("all");

  const filtered = useMemo(() => {
    if (tab === "all") return alerts;
    return alerts.filter((a) => a.state === tab);
  }, [alerts, tab]);

  const activeCount = alerts.filter((a) => a.state === "active").length;
  const ackCount = alerts.filter((a) => a.state === "acknowledged").length;
  const resolvedCount = alerts.filter((a) => a.state === "resolved").length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
            Centralized Alert Engine &amp; Desktop Notifications
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Deduplication, cooldown suppression, acknowledgement, resolution, and native Ubuntu libnotify/D-Bus desktop notifications
          </p>
        </div>
        <Button size="sm" variant="signal" onClick={() => void sendTestNotification()}>
          <Bell className="h-3.5 w-3.5" />
          Send Test Notification
        </Button>
      </div>

      {lastNotificationTest && (
        <div
          className={`rounded-md border px-3 py-2 font-mono text-[11px] ${
            lastNotificationTest.desktopDelivered
              ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--text-primary)]"
              : "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--text-primary)]"
          }`}
        >
          {lastNotificationTest.desktopDelivered
            ? `Ubuntu D-Bus notification #${lastNotificationTest.dbusNotificationId ?? "?"} sent (${lastNotificationTest.capabilities?.desktopEntryId ?? "Strix"})`
            : `Ubuntu desktop banner unavailable (${lastNotificationTest.error ?? lastNotificationTest.suppressedReason ?? "check notification daemon"})`}
          {lastNotificationTest.summary ? ` — ${lastNotificationTest.summary}` : ""}
        </div>
      )}

      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
        <TabsList>
          <TabsTrigger value="all">All ({alerts.length})</TabsTrigger>
          <TabsTrigger value="active">Active ({activeCount})</TabsTrigger>
          <TabsTrigger value="acknowledged">Acknowledged ({ackCount})</TabsTrigger>
          <TabsTrigger value="resolved">Resolved ({resolvedCount})</TabsTrigger>
        </TabsList>
      </Tabs>

      <Card>
        <CardHeader>
          <CardTitle>Alert Feed</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-[var(--text-secondary)]">
              No alerts in this state.
            </div>
          ) : (
            filtered.map((alert) => (
              <div
                key={alert.id}
                className="flex flex-wrap items-start justify-between gap-3 rounded-md border border-[var(--border)] bg-[var(--bg)] p-3"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      level={severityToLevel(alert.severity)}
                      label={alert.severity.toUpperCase()}
                    />
                    <StatusBadge
                      level={
                        alert.state === "resolved"
                          ? "ok"
                          : alert.state === "acknowledged"
                            ? "info"
                            : "warning"
                      }
                      label={alert.state.toUpperCase()}
                    />
                    <span className="font-mono text-[11px] text-[var(--text-secondary)]">
                      {alert.category}
                    </span>
                    <span className="text-xs font-semibold text-[var(--text-primary)]">
                      {alert.title}
                    </span>
                  </div>
                  <p className="text-xs text-[var(--text-primary)]">{alert.message}</p>
                  <div className="flex flex-wrap gap-3 font-mono text-[11px] text-[var(--text-secondary)]">
                    <span>Source: {alert.source}</span>
                    <span>Occurrences: {alert.occurrenceCount}</span>
                    <span>First: {formatDateTime(alert.firstTriggeredAt)}</span>
                    <span>Last: {formatDateTime(alert.lastTriggeredAt)}</span>
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {alert.state === "active" && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => void acknowledgeAlert(alert.id)}
                    >
                      <CheckSquare className="h-3.5 w-3.5" />
                      Ack
                    </Button>
                  )}
                  {alert.state !== "resolved" && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void resolveAlert(alert.id)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Resolve
                    </Button>
                  )}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
