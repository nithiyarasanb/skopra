import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { sentinelApi } from "@/lib/tauri";
import type { DockerExportFormat, DockerLogLine } from "@/types/telemetry";

export function LogExportDialog({
  open,
  onOpenChange,
  containerName,
  lines,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  containerName: string;
  lines: DockerLogLine[];
}) {
  const [format, setFormat] = useState<DockerExportFormat>("txt");
  const [destPath, setDestPath] = useState(
    () => `~/Downloads/strix-docker-${containerName || "logs"}.txt`
  );
  const [includeSecrets, setIncludeSecrets] = useState(false);
  const [confirmUnmasked, setConfirmUnmasked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);

  const handleExport = async () => {
    setBusy(true);
    setResult(null);
    try {
      const saved = await sentinelApi.exportDockerLogs({
        lines: lines.slice(-2000),
        format,
        destPath,
        includeSecrets: includeSecrets && confirmUnmasked,
        confirmed: true,
      });
      setResult(`Exported ${Math.min(lines.length, 2000)} lines to ${saved} (mode 0600).`);
    } catch (err) {
      setResult(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>Export Docker Logs ({containerName})</DialogTitle>
          <DialogDescription>
            Saves the currently buffered filtered log lines with 0600 permissions to a validated path.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 text-xs">
          <div className="grid grid-cols-3 gap-2">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Format</label>
              <Select
                value={format}
                onValueChange={(v) => {
                  const fmt = v as DockerExportFormat;
                  setFormat(fmt);
                  setDestPath((prev) => prev.replace(/\.(txt|json|csv)$/i, `.${fmt}`));
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="txt">TXT</SelectItem>
                  <SelectItem value="json">JSON</SelectItem>
                  <SelectItem value="csv">CSV</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="col-span-2">
              <label className="mb-1 block text-[var(--text-secondary)]">Destination Path</label>
              <Input value={destPath} onChange={(e) => setDestPath(e.target.value)} />
            </div>
          </div>

          <div className="rounded border border-[var(--ok-border)] bg-[var(--ok-soft)] p-2.5 text-[11px] text-[var(--text-primary)] space-y-1">
            <div className="flex items-center gap-1.5 font-semibold">
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--ok)]" />
              <span>Best-effort secret masking enabled by default</span>
            </div>
            <p className="text-[var(--text-secondary)]">
              Bearer tokens, JWTs, AWS key IDs, and key=secret pairs are masked heuristically (not guaranteed to catch custom formats).
            </p>
          </div>

          <div className="space-y-2 rounded border border-[var(--border)] bg-[var(--bg)] p-2.5">
            <label className="flex items-center justify-between">
              <span>Include raw unmasked text</span>
              <Switch
                checked={includeSecrets}
                onCheckedChange={(v) => {
                  setIncludeSecrets(v);
                  if (!v) setConfirmUnmasked(false);
                }}
              />
            </label>
            {includeSecrets && (
              <label className="flex items-center justify-between text-[var(--warn)]">
                <span>Confirm exporting raw secrets without masking</span>
                <Switch checked={confirmUnmasked} onCheckedChange={setConfirmUnmasked} />
              </label>
            )}
          </div>

          {result && (
            <div className="rounded border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--text-primary)]">
              {result}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            disabled={busy || (includeSecrets && !confirmUnmasked)}
            onClick={() => void handleExport()}
          >
            {busy ? "Exporting..." : "Confirm & Export (0600)"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
