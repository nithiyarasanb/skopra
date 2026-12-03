import { useEffect, useState } from "react";
import { CalendarClock, Save } from "lucide-react";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { useSkopraStore } from "@/store/useSkopraStore";
import type { SecurityScannerConfig } from "@/types/telemetry";

const DEFAULT_SCANNER: SecurityScannerConfig = {
  enabled: true,
  scheduleMode: "daily",
  intervalHours: 24,
  dailyHourUtc: 2,
  avEngine: "auto",
  scanPaths: ["/tmp", "/var/tmp", "/dev/shm"],
  scanCves: true,
  cveOnlineLookup: true,
  maxFileSizeMb: 50,
  notifyOnFindings: true,
};

export function ScanScheduleCard() {
  const config = useSkopraStore((s) => s.config);
  const updateConfig = useSkopraStore((s) => s.updateConfig);

  const [draft, setDraft] = useState<SecurityScannerConfig>(
    config?.securityScanner ?? DEFAULT_SCANNER
  );
  const [pathsText, setPathsText] = useState(
    (config?.securityScanner?.scanPaths ?? DEFAULT_SCANNER.scanPaths).join(", ")
  );
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (config?.securityScanner) {
      setDraft(config.securityScanner);
      setPathsText(config.securityScanner.scanPaths.join(", "));
    }
  }, [config]);

  const handleSave = async () => {
    if (!config) return;
    setConfirmOpen(false);
    setFeedback(null);
    const parsedPaths = pathsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const nextConfig = {
      ...config,
      securityScanner: {
        ...draft,
        scanPaths: parsedPaths.length > 0 ? parsedPaths : ["/tmp", "/var/tmp", "/dev/shm"],
      },
    };
    try {
      await updateConfig(nextConfig, true);
      setFeedback("Scheduled Antivirus & CVE policy saved.");
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <Card data-testid="scan-schedule-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CalendarClock className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span>Scheduled Scan &amp; Engine Policy</span>
        </CardTitle>
        <StatusBadge
          level={draft.enabled && draft.scheduleMode !== "manual" ? "ok" : "muted"}
          label={
            !draft.enabled
              ? "Schedule Paused"
              : draft.scheduleMode === "manual"
                ? "Manual Only"
                : `Auto · ${draft.scheduleMode}`
          }
        />
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        {feedback && (
          <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
            {feedback}
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">Schedule Frequency</label>
            <Select
              value={draft.scheduleMode}
              onValueChange={(v) => setDraft({ ...draft, scheduleMode: v })}
            >
              <SelectTrigger className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="manual">Manual Only</SelectItem>
                <SelectItem value="hourly">Hourly</SelectItem>
                <SelectItem value="daily">Daily (24h)</SelectItem>
                <SelectItem value="weekly">Weekly</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">AV Engine Mode</label>
            <Select
              value={draft.avEngine}
              onValueChange={(v) => setDraft({ ...draft, avEngine: v })}
            >
              <SelectTrigger className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">Auto (ClamAV + Native)</SelectItem>
                <SelectItem value="native">Skopra Native Heuristics</SelectItem>
                <SelectItem value="clamav">ClamAV Only</SelectItem>
                <SelectItem value="both">Both (ClamAV + Native)</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">Max File Size (MiB)</label>
            <Input
              type="number"
              min={1}
              max={512}
              value={draft.maxFileSizeMb}
              onChange={(e) =>
                setDraft({ ...draft, maxFileSizeMb: Number(e.target.value) || 50 })
              }
              className="h-8 text-xs"
            />
          </div>
        </div>

        <div>
          <label className="mb-1 block text-[var(--text-secondary)]">
            Monitored Scan Directories (comma-separated)
          </label>
          <Input
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            placeholder="/tmp, /var/tmp, /dev/shm, /home/user/Downloads"
            className="font-mono text-[11px]"
          />
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <span>Enable Auto-Schedule</span>
            <Switch
              tone="signal"
              checked={draft.enabled}
              onCheckedChange={(checked) => setDraft({ ...draft, enabled: checked })}
            />
          </label>
          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <span>Audit CVEs + Apt</span>
            <Switch
              tone="signal"
              checked={draft.scanCves}
              onCheckedChange={(checked) => setDraft({ ...draft, scanCves: checked })}
            />
          </label>
          <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <span>Query OSV.dev CVEs</span>
            <Switch
              tone="signal"
              checked={draft.cveOnlineLookup}
              onCheckedChange={(checked) => setDraft({ ...draft, cveOnlineLookup: checked })}
            />
          </label>
        </div>

        <div className="flex justify-end">
          <Button
            size="sm"
            variant="signal"
            disabled={!config}
            onClick={() => setConfirmOpen(true)}
          >
            <Save className="h-3.5 w-3.5" />
            Save Schedule Policy
          </Button>
        </div>
      </CardContent>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title="Confirm Security Schedule Update"
        description="Save updated Antivirus scan schedule, engine selection, and target directories to ~/.config/skopra/config.toml?"
        confirmLabel="Save Policy"
        onConfirm={() => void handleSave()}
      />
    </Card>
  );
}
