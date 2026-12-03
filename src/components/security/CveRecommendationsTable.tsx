import { useMemo, useState } from "react";
import { CheckCircle2, Copy, Search, ShieldCheck, Wrench } from "lucide-react";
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
import type { CveFinding } from "@/types/telemetry";

export function CveRecommendationsTable({
  cves,
  onApplyFix,
}: {
  cves: CveFinding[];
  onApplyFix: (packageName: string, confirmed: boolean) => Promise<string>;
}) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<string>("all");
  const [fixableOnly, setFixableOnly] = useState(false);
  const [pendingFix, setPendingFix] = useState<CveFinding | null>(null);
  const [busyPkg, setBusyPkg] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return cves.filter((c) => {
      if (fixableOnly && !c.hasFix) return false;
      if (severity !== "all" && c.severity.toLowerCase() !== severity) return false;
      if (!q) return true;
      return (
        c.cveId.toLowerCase().includes(q) ||
        c.packageName.toLowerCase().includes(q) ||
        c.summary.toLowerCase().includes(q)
      );
    });
  }, [cves, search, severity, fixableOnly]);

  const confirmApply = async () => {
    if (!pendingFix) return;
    const item = pendingFix;
    setPendingFix(null);
    setBusyPkg(item.packageName);
    setFeedback(null);
    try {
      const msg = await onApplyFix(item.packageName, true);
      setFeedback(msg);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyPkg(null);
    }
  };

  return (
    <Card data-testid="cve-recommendations-card">
      <CardHeader className="flex-wrap gap-2">
        <CardTitle className="flex items-center gap-2">
          <Wrench className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span>CVE &amp; Package Patch Recommendations ({cves.length})</span>
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative w-48">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter CVE or package"
              className="h-7 pl-7 text-xs"
              aria-label="Filter CVEs"
            />
          </div>
          <Select value={severity} onValueChange={setSeverity}>
            <SelectTrigger className="h-7 w-28 text-xs" aria-label="CVE severity">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Severities</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>
          <Button
            size="sm"
            variant={fixableOnly ? "signal" : "outline"}
            className="h-7 px-2.5 text-[11px]"
            onClick={() => setFixableOnly((v) => !v)}
          >
            Fixable Only
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-3 text-xs">
        {feedback && (
          <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
            {feedback}
          </div>
        )}

        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border)] py-8 text-center text-[var(--text-secondary)]">
            <ShieldCheck className="h-5 w-5 text-[var(--ok)]" />
            <span>
              {cves.length === 0
                ? "Run a Security Scan to audit installed Debian/Ubuntu packages against apt security repositories & OSV.dev CVEs."
                : "No CVE advisories match the current filter."}
            </span>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[var(--border)]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border)] bg-[var(--bg)] text-[11px] uppercase tracking-wide text-[var(--text-secondary)]">
                <tr>
                  <th className="px-3 py-2">CVE / Advisory</th>
                  <th className="px-3 py-2">Package &amp; Versions</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Recommendation &amp; Fix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {filtered.map((c) => {
                  const sevLevel =
                    c.severity === "critical"
                      ? "critical"
                      : c.severity === "high" || c.severity === "medium"
                        ? "warning"
                        : "info";

                  return (
                    <tr key={c.id} className="hover:bg-[var(--card-hover)] align-top">
                      <td className="px-3 py-2.5 font-mono">
                        <div className="font-semibold text-[var(--text-primary)]">{c.cveId}</div>
                        <div className="text-[10px] text-[var(--text-muted)]">{c.source}</div>
                      </td>
                      <td className="px-3 py-2.5 font-mono">
                        <div className="font-semibold text-[var(--accent)]">{c.packageName}</div>
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          {c.installedVersion}
                          {c.fixedVersion ? ` -> ${c.fixedVersion}` : ""}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-col gap-1 items-start">
                          <StatusBadge
                            level={sevLevel}
                            label={
                              c.cvssScore != null
                                ? `${c.severity.toUpperCase()} (${c.cvssScore.toFixed(1)})`
                                : c.severity.toUpperCase()
                            }
                          />
                          <StatusBadge
                            level={c.hasFix ? "ok" : "muted"}
                            label={c.hasFix ? "Fix Available" : "Monitor / No Fix"}
                          />
                        </div>
                      </td>
                      <td className="px-3 py-2.5 space-y-1.5 max-w-md">
                        <div className="text-[var(--text-primary)]">{c.summary}</div>
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          {c.recommendation}
                        </div>
                        {c.fixCommand && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            <code className="rounded bg-[var(--bg)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-primary)]">
                              {c.fixCommand}
                            </code>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-2 text-[10px]"
                              onClick={() => void navigator.clipboard?.writeText(c.fixCommand!)}
                            >
                              <Copy className="h-3 w-3" />
                              Copy
                            </Button>
                            {c.hasFix && c.source === "apt-security" && (
                              <Button
                                size="sm"
                                variant="signal"
                                className="h-6 px-2 text-[10px]"
                                disabled={busyPkg === c.packageName}
                                onClick={() => setPendingFix(c)}
                              >
                                <CheckCircle2 className="h-3 w-3" />
                                {busyPkg === c.packageName ? "Upgrading..." : "Apply Fix"}
                              </Button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>

      <ConfirmDialog
        open={pendingFix !== null}
        onOpenChange={(open) => {
          if (!open) setPendingFix(null);
        }}
        title="Confirm Package Security Upgrade"
        description={
          pendingFix
            ? `Run \`pkexec apt-get install -y --only-upgrade ${pendingFix.packageName}\` to install ${pendingFix.fixedVersion ?? "the latest security release"}? Your desktop Polkit password prompt will confirm privilege escalation.`
            : ""
        }
        confirmLabel="Upgrade Package"
        onConfirm={() => void confirmApply()}
      />
    </Card>
  );
}
