import { useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, FolderLock, ShieldAlert } from "lucide-react";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/utils";
import type { AvFinding } from "@/types/telemetry";

export function AvScanPanel({
  findings,
  onQuarantine,
}: {
  findings: AvFinding[];
  onQuarantine: (findingId: string, confirmed: boolean) => Promise<void>;
}) {
  const [confirmItem, setConfirmItem] = useState<AvFinding | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const handleQuarantine = async () => {
    if (!confirmItem) return;
    const item = confirmItem;
    setConfirmItem(null);
    setBusyId(item.id);
    setFeedback(null);
    try {
      await onQuarantine(item.id, true);
      setFeedback(`Quarantined "${item.filePath}" into ~/.local/share/skopra/quarantine/.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card data-testid="av-findings-panel">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldAlert className="h-3.5 w-3.5 text-[var(--crit)]" />
          <span>Antivirus &amp; Native Heuristic Threat Findings ({findings.length})</span>
        </CardTitle>
        <StatusBadge
          level={findings.some((f) => !f.quarantined) ? "critical" : "ok"}
          label={
            findings.some((f) => !f.quarantined)
              ? `${findings.filter((f) => !f.quarantined).length} Active`
              : "Clean / Quarantined"
          }
        />
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        {feedback && (
          <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
            {feedback}
          </div>
        )}

        {findings.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border)] py-8 text-center text-[var(--text-secondary)]">
            <CheckCircle2 className="h-5 w-5 text-[var(--ok)]" />
            <span>No malware signatures or suspicious heuristic threats detected in recent scans.</span>
          </div>
        ) : (
          <div className="space-y-2.5">
            {findings.map((f) => {
              const canQuarantine =
                !f.quarantined &&
                !f.filePath.startsWith("/usr/") &&
                !f.filePath.startsWith("/bin/") &&
                !f.filePath.startsWith("/sbin/") &&
                !f.filePath.startsWith("/lib/") &&
                !f.filePath.startsWith("/etc/");

              return (
                <div
                  key={f.id}
                  data-testid={`av-finding-${f.ruleName}`}
                  className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 space-y-2"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge
                          level={
                            f.quarantined
                              ? "ok"
                              : f.severity === "critical"
                                ? "critical"
                                : "warning"
                          }
                          label={f.quarantined ? "QUARANTINED" : f.severity.toUpperCase()}
                        />
                        <span className="font-mono font-semibold text-[var(--text-primary)]">
                          {f.ruleName}
                        </span>
                        <span className="text-[11px] text-[var(--text-muted)]">· {f.engine}</span>
                      </div>
                      <div className="break-all font-mono text-[11px] text-[var(--text-primary)]">
                        {f.filePath}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="font-mono text-[10px] text-[var(--text-muted)]">
                        {formatDateTime(f.detectedAt)}
                      </span>
                      {canQuarantine && (
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={busyId === f.id}
                          onClick={() => setConfirmItem(f)}
                          data-testid={`quarantine-btn-${f.id}`}
                        >
                          <FolderLock className="h-3.5 w-3.5" />
                          {busyId === f.id ? "Quarantining..." : "Quarantine"}
                        </Button>
                      )}
                    </div>
                  </div>

                  <p className="text-[11px] text-[var(--text-secondary)]">{f.summary}</p>
                  <div className="rounded border border-[var(--border)] bg-[var(--card)] p-2 text-[11px] space-y-1">
                    <div className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                      <AlertTriangle className="h-3 w-3 text-[var(--warn)]" />
                      Recommendation:
                    </div>
                    <p className="text-[var(--text-secondary)]">{f.recommendation}</p>
                    {f.sha256 && (
                      <div className="font-mono text-[10px] text-[var(--text-muted)] break-all">
                        SHA-256: {f.sha256}
                      </div>
                    )}
                    {f.quarantinePath && (
                      <div className="font-mono text-[10px] text-[var(--ok)] break-all">
                        Vault Path: {f.quarantinePath}
                      </div>
                    )}
                    {f.fixCommand && !f.quarantined && (
                      <div className="flex items-center justify-between gap-2 pt-1">
                        <code className="truncate font-mono text-[10px] text-[var(--text-primary)]">
                          {f.fixCommand}
                        </code>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-6 px-2 text-[10px]"
                          onClick={() => void navigator.clipboard?.writeText(f.fixCommand!)}
                        >
                          <Copy className="h-3 w-3" />
                          Copy
                        </Button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </CardContent>

      <ConfirmDialog
        open={confirmItem !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmItem(null);
        }}
        title="Confirm File Quarantine"
        description={
          confirmItem
            ? `Move "${confirmItem.filePath}" into Skopra's 0700 quarantine vault with read-only 0400 permissions? System directories (/usr, /etc, /bin) are protected from automatic removal.`
            : ""
        }
        confirmLabel="Quarantine File"
        destructive
        onConfirm={() => void handleQuarantine()}
      />
    </Card>
  );
}
