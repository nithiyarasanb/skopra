import { useEffect } from "react";
import { AlertTriangle, Bell, BellOff, CheckCircle2, Lock, Send } from "lucide-react";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useFeatureStore } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";
import type {
  AlertSeverity,
  FeatureId,
  NotificationCategory,
  SkopraConfig,
} from "@/types/telemetry";

const CATEGORY_LIST: Array<{
  id: NotificationCategory;
  label: string;
  feature?: FeatureId;
}> = [
  { id: "alerts", label: "Alerts" },
  { id: "system", label: "System" },
  { id: "network", label: "Network" },
  { id: "vpn", label: "VPN", feature: "vpnManager" },
  { id: "services", label: "Services", feature: "serviceMonitoring" },
  { id: "security", label: "Security (AV/CVE)", feature: "securityScanner" },
  { id: "docker", label: "Docker", feature: "dockerLogs" },
  { id: "firewall", label: "Firewall", feature: "firewallMonitor" },
  { id: "dns", label: "DNS", feature: "dnsDiagnostics" },
  { id: "journal", label: "Journal Logs", feature: "journalViewer" },
];

export function NotificationsSettings({
  draft,
  onChange,
}: {
  draft: SkopraConfig["notifications"];
  onChange: (next: SkopraConfig["notifications"]) => void;
}) {
  const notificationStatus = useSkopraStore((s) => s.notificationStatus);
  const lastNotificationTest = useSkopraStore((s) => s.lastNotificationTest);
  const fetchNotificationStatus = useSkopraStore((s) => s.fetchNotificationStatus);
  const sendTestNotification = useSkopraStore((s) => s.sendTestNotification);
  const muteNotifications = useSkopraStore((s) => s.muteNotifications);
  const features = useFeatureStore((s) => s.features);

  useEffect(() => {
    void fetchNotificationStatus();
  }, [fetchNotificationStatus]);

  const isMuted = Boolean(
    notificationStatus?.mutedUntil && new Date(notificationStatus.mutedUntil) > new Date()
  );

  return (
    <Card data-testid="notifications-settings-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bell className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span className="uppercase tracking-wide text-[11px]">Notification Bar Popups</span>
        </CardTitle>
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge
            level={
              notificationStatus == null
                ? "muted"
                : notificationStatus.serverReachable
                  ? "ok"
                  : "warning"
            }
            label={
              notificationStatus == null
                ? "Status on Desktop"
                : notificationStatus.serverReachable
                  ? notificationStatus.supportsActions
                    ? "Reachable · Actions OK"
                    : "Reachable · Basic"
                  : "Fallback Toast Mode"
            }
          />
          <Button
            size="sm"
            variant="signal"
            onClick={() => void sendTestNotification("alerts")}
            data-testid="send-test-popup-btn"
          >
            <Send className="h-3.5 w-3.5" />
            Send Test Popup
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void muteNotifications(isMuted ? null : 1)}
          >
            {isMuted ? <Bell className="h-3.5 w-3.5" /> : <BellOff className="h-3.5 w-3.5" />}
            {isMuted ? "Unmute" : "Mute 1h"}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-3.5 text-xs">
        {/* Diagnostics for Ubuntu Desktop Delivery */}
        {notificationStatus?.runningAsRoot && (
          <div className="flex items-start gap-2 rounded border border-[var(--crit-border)] bg-[var(--crit-soft)] px-3 py-2 text-[11px] text-[var(--crit)]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              Running as root can prevent GNOME/Ubuntu notification banners from appearing on your
              desktop session bus. Launch Skopra as your desktop user.
            </span>
          </div>
        )}

        {notificationStatus?.gnomeBannersEnabled === false && (
          <div className="flex items-start gap-2 rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2 text-[11px] text-[var(--warn)]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              GNOME &ldquo;Do Not Disturb&rdquo; (show-banners=false) is active — Ubuntu hides
              floating banners until enabled in Ubuntu Settings → Notifications.
            </span>
          </div>
        )}

        {lastNotificationTest && (
          <div
            data-testid="notification-test-outcome"
            className={`flex items-start gap-2 rounded border px-3 py-2 font-mono text-[11px] ${
              lastNotificationTest.desktopDelivered
                ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--text-primary)]"
                : "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--text-primary)]"
            }`}
          >
            <CheckCircle2
              className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${
                lastNotificationTest.desktopDelivered ? "text-[var(--ok)]" : "text-[var(--warn)]"
              }`}
            />
            <div className="min-w-0 space-y-0.5">
              <div>
                {lastNotificationTest.desktopDelivered
                  ? `Ubuntu D-Bus delivered notification #${lastNotificationTest.dbusNotificationId ?? "?"} (desktop-entry: ${lastNotificationTest.capabilities?.desktopEntryId ?? "Skopra"})`
                  : `Desktop banner unavailable (${lastNotificationTest.error ?? lastNotificationTest.suppressedReason ?? "fallback toast used"})`}
              </div>
              {lastNotificationTest.summary && (
                <div className="text-[10px] text-[var(--text-secondary)]">
                  {lastNotificationTest.summary}
                </div>
              )}
            </div>
          </div>
        )}

        {/* PDF Page 6 Live Popup Preview Stack */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-primary)]">
                <span className="h-2 w-2 rounded-full bg-[var(--accent)]" />
                <span>Skopra · Docker</span>
                <span className="font-normal text-[var(--text-muted)]">now</span>
              </div>
              <div className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                api-worker restarted cleanly (exit 0)
              </div>
            </div>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-[11px] shrink-0"
              onClick={() => void sendTestNotification("docker")}
            >
              Test
            </Button>
          </div>

          <div className="rounded-lg border border-[var(--ovpn3-border)] bg-[var(--ovpn3-soft)] p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--ovpn3-text)]">
                <span className="h-2 w-2 rounded-full bg-[var(--cta)]" />
                <span>Skopra · VPN</span>
                <span className="font-normal text-[var(--text-muted)]">OAuth2</span>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="h-7 px-2 text-[11px]"
                onClick={() => void sendTestNotification("vpn")}
              >
                Test
              </Button>
            </div>
            <div className="text-[11px] text-[var(--text-primary)]">
              OpenVPN3 session waiting for browser login · Times out in 02:54
            </div>
            <div className="flex items-center gap-1.5">
              <span className="rounded bg-[var(--cta)] px-2 py-0.5 text-[10px] font-medium text-[var(--on-cta)]">
                Open browser
              </span>
              <span className="rounded border border-[var(--border)] bg-[var(--card)] px-2 py-0.5 text-[10px] text-[var(--text-secondary)]">
                Dismiss
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-secondary)]">
                <Lock className="h-3 w-3" />
                <span>Skopra · Alert (Locked Redacted Popup)</span>
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                New alert received while locked. Unlock Skopra to inspect details.
              </div>
            </div>
            <span className="rounded border border-[var(--border)] px-2 py-0.5 text-[10px] text-[var(--text-secondary)] shrink-0">
              Open
            </span>
          </div>
        </div>

        {/* Popup Policy Controls */}
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <div>
              <div className="font-medium text-[var(--text-primary)]">Ubuntu Desktop Popups</div>
              <div className="text-[10px] text-[var(--text-secondary)]">
                Send native org.freedesktop.Notifications banners
              </div>
            </div>
            <Switch
              tone="signal"
              checked={draft.enabled}
              onCheckedChange={(enabled) => onChange({ ...draft, enabled })}
            />
          </label>

          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <div>
              <div className="font-medium text-[var(--text-primary)]">Mirror Inside App</div>
              <div className="text-[10px] text-[var(--text-secondary)]">
                Also show floating toasts inside Skopra window
              </div>
            </div>
            <Switch
              tone="signal"
              checked={draft.mirrorInAppToasts ?? false}
              onCheckedChange={(mirrorInAppToasts) =>
                onChange({ ...draft, mirrorInAppToasts })
              }
            />
          </label>

          <div className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <span className="font-medium text-[var(--text-primary)]">Minimum Severity</span>
            <Select
              value={draft.minSeverity}
              onValueChange={(v) => onChange({ ...draft, minSeverity: v as AlertSeverity })}
            >
              <SelectTrigger className="h-7 w-28 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="info">Info</SelectItem>
                <SelectItem value="warning">Warning</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <div>
              <div className="font-medium text-[var(--text-primary)]">Persist Critical</div>
              <div className="text-[10px] text-[var(--text-secondary)]">
                Pin critical alerts until dismissed
              </div>
            </div>
            <Switch
              tone="signal"
              checked={draft.persistCritical}
              onCheckedChange={(persistCritical) => onChange({ ...draft, persistCritical })}
            />
          </label>

          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2 sm:col-span-2">
            <div>
              <div className="font-medium text-[var(--text-primary)]">
                Show Details When App Locked
              </div>
              <div className="text-[10px] text-[var(--text-secondary)]">
                Off by default: redacted locked popups hide alert titles and sensitive payloads
              </div>
            </div>
            <Switch
              tone="signal"
              checked={draft.showDetailsWhenLocked}
              onCheckedChange={(showDetailsWhenLocked) =>
                onChange({ ...draft, showDetailsWhenLocked })
              }
            />
          </label>
        </div>

        {/* Quiet Hours */}
        <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-2.5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-medium text-[var(--text-primary)]">Quiet Hours</span>
            <Switch
              tone="signal"
              checked={draft.quietHoursEnabled}
              onCheckedChange={(quietHoursEnabled) => onChange({ ...draft, quietHoursEnabled })}
            />
          </div>
          {draft.quietHoursEnabled && (
            <div className="grid grid-cols-2 gap-2 sm:max-w-xs">
              <div>
                <label className="mb-1 block text-[10px] text-[var(--text-secondary)]">Start</label>
                <Input
                  type="time"
                  value={draft.quietHoursStart}
                  onChange={(e) => onChange({ ...draft, quietHoursStart: e.target.value })}
                />
              </div>
              <div>
                <label className="mb-1 block text-[10px] text-[var(--text-secondary)]">End</label>
                <Input
                  type="time"
                  value={draft.quietHoursEnd}
                  onChange={(e) => onChange({ ...draft, quietHoursEnd: e.target.value })}
                />
              </div>
            </div>
          )}
        </div>

        {/* Category Filters */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-medium text-[var(--text-primary)]">Categories</span>
            {notificationStatus?.desktopEntryId && (
              <span className="font-mono text-[10px] text-[var(--text-muted)]">
                App ID: {notificationStatus.desktopEntryId}
              </span>
            )}
          </div>
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
            {CATEGORY_LIST.map((cat) => {
              const featEnabled =
                !cat.feature ||
                (features.find((f) => f.id === cat.feature)?.enabled ?? false);
              const checked = draft.categories?.[cat.id] ?? true;
              return (
                <label
                  key={cat.id}
                  className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[var(--text-primary)]">
                      {cat.label}
                    </div>
                    {!featEnabled && (
                      <div className="text-[10px] text-[var(--text-muted)]">Module off</div>
                    )}
                  </div>
                  <Switch
                    tone="signal"
                    checked={checked}
                    disabled={!featEnabled}
                    onCheckedChange={(v) =>
                      onChange({
                        ...draft,
                        categories: { ...draft.categories, [cat.id]: v },
                      })
                    }
                  />
                </label>
              );
            })}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
