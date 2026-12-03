import { useEffect, useState } from "react";
import {
  Check,
  Database,
  HardDriveDownload,
  Palette,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { AuthSettings } from "@/components/settings/AuthSettings";
import { AuthorLicenseSettings } from "@/components/settings/AuthorLicenseSettings";
import { FeaturesSettings } from "@/components/settings/FeaturesSettings";
import { NotificationsSettings } from "@/components/settings/NotificationsSettings";
import { skopraApi } from "@/lib/tauri";
import { THEME_PRESETS } from "@/lib/themes";
import { formatBytes, formatDateTime } from "@/lib/utils";
import type { SkopraConfig } from "@/types/telemetry";
import { useSkopraStore } from "@/store/useSkopraStore";

export function SettingsPage() {
  const config = useSkopraStore((s) => s.config);
  const storage = useSkopraStore((s) => s.storage);
  const journalRetention = useSkopraStore((s) => s.journalRetention);
  const theme = useSkopraStore((s) => s.theme);
  const setTheme = useSkopraStore((s) => s.setTheme);
  const matrixRainEnabled = useSkopraStore((s) => s.matrixRainEnabled);
  const setMatrixRainEnabled = useSkopraStore((s) => s.setMatrixRainEnabled);
  const updateConfig = useSkopraStore((s) => s.updateConfig);
  const runRetentionCleanup = useSkopraStore((s) => s.runRetentionCleanup);

  const [draft, setDraft] = useState<SkopraConfig | null>(config);
  const [confirmSaveOpen, setConfirmSaveOpen] = useState(false);
  const [confirmAutostartOpen, setConfirmAutostartOpen] = useState(false);
  const [pendingAutostart, setPendingAutostart] = useState(false);
  const [backupPath, setBackupPath] = useState("/tmp/skopra-backup.db");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  useEffect(() => {
    setDraft(config);
  }, [config]);

  const saveSettings = async () => {
    if (!draft) return;
    try {
      await updateConfig(draft, true);
      setStatusMsg("Configuration validated and persisted with 0600 permissions.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const applyAutostart = async () => {
    if (!draft) return;
    try {
      const enabled = await skopraApi.setAutostart(pendingAutostart, true);
      setDraft({ ...draft, autostartEnabled: enabled });
      setStatusMsg(
        enabled
          ? "Created XDG autostart desktop launcher in ~/.config/autostart/."
          : "Removed XDG autostart entry."
      );
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const doBackup = async () => {
    try {
      const path = await skopraApi.backupDatabase(backupPath);
      setStatusMsg(`SQLite online backup written to ${path}`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
            Settings
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Modules, Ubuntu notification popups, themes, collection intervals, OpenVPN3 compression, and retention policy
          </p>
        </div>
        {draft && (
          <Button size="sm" variant="signal" onClick={() => setConfirmSaveOpen(true)}>
            <Save className="h-3.5 w-3.5" />
            Save Settings
          </Button>
        )}
      </div>

      {statusMsg && (
        <div className="rounded-md border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-xs text-[var(--text-primary)]">
          {statusMsg}
        </div>
      )}

      {/* PDF Page 6 Primary Grid: Features (left) + Notification Bar Popups (right) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-6">
          <FeaturesSettings />
        </div>
        <div className="xl:col-span-6">
          <NotificationsSettings
            draft={
              draft?.notifications ?? {
                enabled: true,
                mirrorInAppToasts: false,
                minSeverity: "warning",
                showDesktopResolved: false,
                categories: {},
                quietHoursEnabled: false,
                quietHoursStart: "22:00",
                quietHoursEnd: "07:00",
                persistCritical: true,
                showDetailsWhenLocked: false,
              }
            }
            onChange={(nextNotif) => {
              if (draft) setDraft({ ...draft, notifications: nextNotif });
            }}
          />
        </div>
      </div>

      {/* Appearance & Theme Presets */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Palette className="h-3.5 w-3.5 text-[var(--accent)]" />
            Appearance &amp; Theme Presets
          </CardTitle>
          <StatusBadge level="info" label={`Active: ${theme}`} />
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {THEME_PRESETS.map((preset) => {
              const selected = theme === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  data-testid={`theme-card-${preset.id}`}
                  onClick={() => setTheme(preset.id)}
                  className={`skopra-card rounded-lg border p-3 text-left transition-colors ${
                    selected
                      ? "border-[var(--accent)] bg-[var(--accent-soft)]"
                      : "border-[var(--border)] bg-[var(--bg)] hover:border-[var(--border-strong)]"
                  }`}
                >
                  {/* Live preview swatch scoped to preset's real CSS variables */}
                  <div
                    data-theme={preset.id}
                    className="mb-2.5 rounded-md border border-[var(--border)] bg-[var(--bg)] p-2.5 text-[var(--text-primary)]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-[var(--text-primary)]">
                        {preset.name}
                      </span>
                      <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium bg-[var(--accent-soft)] text-[var(--accent)] border border-[var(--accent)]">
                        {preset.id}
                      </span>
                    </div>
                    <div className="mt-2 rounded border border-[var(--border)] bg-[var(--card)] p-2 flex items-center justify-between">
                      <span className="text-[10px] text-[var(--text-secondary)]">
                        Telemetry preview
                      </span>
                      <div className="flex items-center gap-1.5" aria-hidden="true">
                        <span className="h-2.5 w-2.5 rounded-full bg-[var(--accent)]" />
                        <span className="h-2.5 w-2.5 rounded-full bg-[var(--ok)]" />
                        <span className="h-2.5 w-2.5 rounded-full bg-[var(--warn)]" />
                        <span className="h-2.5 w-2.5 rounded-full bg-[var(--crit)]" />
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--text-primary)]">
                      {preset.name}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-secondary)]">
                        {preset.styleGroup === "smooth" ? "Smooth UI" : "Classic Old"}
                      </span>
                      {selected && <Check className="h-3.5 w-3.5 text-[var(--accent)] shrink-0" />}
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-[var(--text-secondary)]">
                    {preset.description}
                  </p>
                </button>
              );
            })}
          </div>

          <div className="flex items-center justify-between rounded-md border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 text-xs">
            <div className="flex items-start gap-2.5">
              <Sparkles className="mt-0.5 h-4 w-4 text-[var(--accent)] shrink-0" />
              <div>
                <div className="font-medium text-[var(--text-primary)]">
                  Matrix Digital Rain Backdrop
                </div>
                <div className="text-[11px] text-[var(--text-secondary)]">
                  Optional animated canvas behind content in Matrix theme (opacity 0.08, off by default, auto-disabled under prefers-reduced-motion, paused when hidden)
                </div>
              </div>
            </div>
            <Switch
              aria-label="Toggle Matrix digital rain"
              checked={matrixRainEnabled}
              onCheckedChange={setMatrixRainEnabled}
            />
          </div>
        </CardContent>
      </Card>

      <AuthSettings />

      <AuthorLicenseSettings />

      {!draft ? (
        <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] py-10 text-center text-xs text-[var(--text-secondary)]">
          Waiting for Skopra configuration from desktop backend...
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Collection Intervals (seconds)</CardTitle>
              </CardHeader>
              <CardContent className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    System / CPU / RAM (s)
                  </label>
                  <Input
                    type="number"
                    value={draft.intervals.systemSecs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        intervals: { ...draft.intervals, systemSecs: Number(e.target.value) },
                      })
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    Disk &amp; Inodes (s)
                  </label>
                  <Input
                    type="number"
                    value={draft.intervals.diskSecs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        intervals: { ...draft.intervals, diskSecs: Number(e.target.value) },
                      })
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    Network &amp; VPN (s)
                  </label>
                  <Input
                    type="number"
                    value={draft.intervals.networkSecs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        intervals: { ...draft.intervals, networkSecs: Number(e.target.value) },
                      })
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    DNS Diagnostics (s)
                  </label>
                  <Input
                    type="number"
                    value={draft.intervals.dnsSecs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        intervals: { ...draft.intervals, dnsSecs: Number(e.target.value) },
                      })
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    Firewall Log Tail (s)
                  </label>
                  <Input
                    type="number"
                    value={draft.intervals.firewallSecs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        intervals: { ...draft.intervals, firewallSecs: Number(e.target.value) },
                      })
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    OpenVPN3 Compression
                  </label>
                  <Select
                    value={draft.vpn?.allowCompression ?? "asym"}
                    onValueChange={(v) =>
                      setDraft({
                        ...draft,
                        vpn: {
                          ...(draft.vpn ?? { allowCompression: "asym" }),
                          allowCompression: v as "asym" | "yes" | "no",
                        },
                      })
                    }
                  >
                    <SelectTrigger className="text-xs">
                      <SelectValue />
                    </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="asym">asym (Recommended)</SelectItem>
                        <SelectItem value="yes">yes</SelectItem>
                        <SelectItem value="no">no</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    Firewall IP Lookup Mode
                  </label>
                  <Select
                    value={draft.network.ipLookupMode ?? "hybrid"}
                    onValueChange={(v) =>
                      setDraft({
                        ...draft,
                        network: { ...draft.network, ipLookupMode: v },
                      })
                    }
                  >
                    <SelectTrigger className="text-xs" aria-label="IP lookup mode">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="hybrid">Hybrid (PTR + Cymru ASN + GeoIP)</SelectItem>
                      <SelectItem value="dns-asn-only">DNS PTR + Cymru ASN Only</SelectItem>
                      <SelectItem value="local-only">Offline Local CIDR Only</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <label className="col-span-2 flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
                  <span>Capture Kernel Netfilter Firewall Logs (journalctl -k)</span>
                  <Switch
                    checked={draft.network.firewallCaptureJournalKernel ?? true}
                    onCheckedChange={(checked) =>
                      setDraft({
                        ...draft,
                        network: { ...draft.network, firewallCaptureJournalKernel: checked },
                      })
                    }
                  />
                </label>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Alert Thresholds (%)</CardTitle>
              </CardHeader>
              <CardContent className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    CPU Warn / Crit (%)
                  </label>
                  <div className="flex gap-2">
                    <Input
                      type="number"
                      value={draft.thresholds.cpuWarnPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: { ...draft.thresholds, cpuWarnPct: Number(e.target.value) },
                        })
                      }
                    />
                    <Input
                      type="number"
                      value={draft.thresholds.cpuCritPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: { ...draft.thresholds, cpuCritPct: Number(e.target.value) },
                        })
                      }
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    RAM Warn / Crit (%)
                  </label>
                  <div className="flex gap-2">
                    <Input
                      type="number"
                      value={draft.thresholds.memoryWarnPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: {
                            ...draft.thresholds,
                            memoryWarnPct: Number(e.target.value),
                          },
                        })
                      }
                    />
                    <Input
                      type="number"
                      value={draft.thresholds.memoryCritPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: {
                            ...draft.thresholds,
                            memoryCritPct: Number(e.target.value),
                          },
                        })
                      }
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">
                    Disk Warn / Crit (%)
                  </label>
                  <div className="flex gap-2">
                    <Input
                      type="number"
                      value={draft.thresholds.diskWarnPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: { ...draft.thresholds, diskWarnPct: Number(e.target.value) },
                        })
                      }
                    />
                    <Input
                      type="number"
                      value={draft.thresholds.diskCritPct}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          thresholds: { ...draft.thresholds, diskCritPct: Number(e.target.value) },
                        })
                      }
                    />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="h-3.5 w-3.5 text-[var(--accent)]" />
                  SQLite Retention &amp; Backup
                </CardTitle>
                <Button size="sm" variant="outline" onClick={() => void runRetentionCleanup()}>
                  <Trash2 className="h-3.5 w-3.5" />
                  Run Cleanup Now
                </Button>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-[var(--text-secondary)]">
                      Retention Period (days)
                    </label>
                    <Input
                      type="number"
                      value={draft.retention.retentionDays}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          retention: { ...draft.retention, retentionDays: Number(e.target.value) },
                        })
                      }
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[var(--text-secondary)]">
                      Max DB Size (MiB)
                    </label>
                    <Input
                      type="number"
                      value={draft.retention.maxDbSizeMb}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          retention: { ...draft.retention, maxDbSizeMb: Number(e.target.value) },
                        })
                      }
                    />
                  </div>
                </div>

                {storage && (
                  <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-[11px] text-[var(--text-primary)] space-y-1">
                    <div>Path: {storage.dbPath}</div>
                    <div>
                      Size: {formatBytes(storage.dbSizeBytes)} / {storage.maxDbSizeMb} MiB cap
                    </div>
                    <div>
                      Rows: metrics {storage.metricsCount} · fw {storage.firewallCount} · dns{" "}
                      {storage.dnsCount} · net {storage.networkEventsCount} · alerts{" "}
                      {storage.alertsCount}
                    </div>
                    <div>
                      Security &amp; Enrichment: ip_cache {storage.ipLookupCount ?? 0} · scans{" "}
                      {storage.scanRunsCount ?? 0} · cves {storage.cveFindingsCount ?? 0}
                    </div>
                    <div>
                      Oldest record:{" "}
                      {storage.oldestRecordTs ? formatDateTime(storage.oldestRecordTs) : "none"}
                    </div>
                  </div>
                )}

                <div className="flex gap-2">
                  <Input value={backupPath} onChange={(e) => setBackupPath(e.target.value)} />
                  <Button size="sm" variant="secondary" onClick={() => void doBackup()}>
                    <HardDriveDownload className="h-3.5 w-3.5" />
                    Backup DB
                  </Button>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 text-[var(--ok)]" />
                  Desktop Integration, journald &amp; Security Guards
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">
                      Desktop Notifications
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      Native Ubuntu D-Bus / libnotify alerts
                    </div>
                  </div>
                  <Switch
                    checked={draft.notifications.enabled}
                    onCheckedChange={(checked) =>
                      setDraft({
                        ...draft,
                        notifications: { ...draft.notifications, enabled: checked },
                      })
                    }
                  />
                </div>

                <div className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">
                      Start on Login (XDG Autostart)
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      Writes ~/.config/autostart/skopra.desktop
                    </div>
                  </div>
                  <Switch
                    checked={draft.autostartEnabled}
                    onCheckedChange={(checked) => {
                      setPendingAutostart(checked);
                      setConfirmAutostartOpen(true);
                    }}
                  />
                </div>

                <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3 space-y-1.5 text-[11px]">
                  <div className="font-semibold text-[var(--text-primary)]">
                    systemd-journald Independent Retention
                  </div>
                  <div className="font-mono text-[var(--text-secondary)]">
                    Current usage: {journalRetention?.diskUsage ?? "—"} · Configured MaxUse:{" "}
                    {journalRetention?.configuredMaxUse ?? "system default"}
                  </div>
                  <div className="text-[var(--text-secondary)]">
                    Recommended non-destructive configuration in{" "}
                    <code>/etc/systemd/journald.conf.d/99-skopra-retention.conf</code>:
                    <code className="ml-1 text-[var(--text-primary)]">
                      SystemMaxUse={draft.retention.journaldMaxUseMb}M MaxRetentionSec=
                      {draft.retention.retentionDays}day
                    </code>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2 pt-1">
                  <StatusBadge level="ok" label="Firewall Read-Only" />
                  <StatusBadge level="ok" label="No Auto Service Restart" />
                  <StatusBadge level="ok" label="No Auto DNS Edit" />
                  <StatusBadge level="ok" label="No Public API" />
                </div>
              </CardContent>
            </Card>
          </div>
        </>
      )}

      <ConfirmDialog
        open={confirmSaveOpen}
        onOpenChange={setConfirmSaveOpen}
        title="Confirm Configuration Update"
        description="Apply updated collection intervals, retention policy, and alert thresholds to ~/.config/skopra/config.toml?"
        confirmLabel="Apply Settings"
        onConfirm={() => void saveSettings()}
      />

      <ConfirmDialog
        open={confirmAutostartOpen}
        onOpenChange={setConfirmAutostartOpen}
        title={pendingAutostart ? "Enable Startup on Login" : "Disable Startup on Login"}
        description="Skopra never modifies login autostart without explicit confirmation. Proceed?"
        confirmLabel="Confirm"
        onConfirm={() => void applyAutostart()}
      />
    </div>
  );
}
