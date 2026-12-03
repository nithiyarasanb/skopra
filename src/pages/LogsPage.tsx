import { useMemo, useState } from "react";
import { Download, ScrollText, Search, User } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { StatusBadge, severityToLevel } from "@/components/shared/StatusBadge";
import { sentinelApi } from "@/lib/tauri";
import { formatDateTime } from "@/lib/utils";
import type { JournalEntry } from "@/types/telemetry";
import { useSentinelStore } from "@/store/useSentinelStore";

type JournalScope = "all" | "user" | "system";

function parseUidInput(raw: string): number | undefined {
  const t = raw.trim();
  if (!t || !/^\d+$/.test(t)) return undefined;
  return Number(t);
}

export function LogsPage() {
  const entries = useSentinelStore((s) => s.journalEntries);
  const retention = useSentinelStore((s) => s.journalRetention);
  const fetchJournalLogs = useSentinelStore((s) => s.fetchJournalLogs);

  const [scope, setScope] = useState<JournalScope>("all");
  const [userFilter, setUserFilter] = useState("");
  const [priority, setPriority] = useState("6");
  const [category, setCategory] = useState("ALL");
  const [unit, setUnit] = useState("");
  const [search, setSearch] = useState("");
  const [sinceMinutes, setSinceMinutes] = useState("60");
  const [selectedEntry, setSelectedEntry] = useState<JournalEntry | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportFormat, setExportFormat] = useState<"json" | "csv">("json");
  const [exportPath, setExportPath] = useState("/tmp/strix-logs.json");
  const [exportResult, setExportResult] = useState<string | null>(null);

  const runQuery = (override?: { scope?: JournalScope; userFilter?: string }) => {
    const nextScope = override?.scope ?? scope;
    const nextUser = override?.userFilter ?? userFilter;
    const uidFilter = parseUidInput(nextUser);
    void fetchJournalLogs({
      minPriority: Number(priority),
      category: category === "ALL" ? undefined : category,
      unit: unit.trim() || undefined,
      search: search.trim() || undefined,
      sinceMinutes: Number(sinceMinutes),
      scope: nextScope,
      uidFilter,
    });
  };

  const detectedUsers = useMemo(() => {
    const map = new Map<string, { label: string; uid?: number | null; count: number }>();
    for (const e of entries) {
      const key =
        e.username || (e.uid != null ? `uid:${e.uid}` : e.scope === "system" ? "root" : "");
      if (!key) continue;
      const existing = map.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        map.set(key, { label: key, uid: e.uid, count: 1 });
      }
    }
    return Array.from(map.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [entries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const uq = userFilter.trim().toLowerCase();
    const parsedUid = parseUidInput(userFilter);

    return entries.filter((e) => {
      if (scope !== "all" && e.scope && e.scope !== scope) return false;
      if (category !== "ALL" && e.category.toLowerCase() !== category.toLowerCase()) return false;
      if (unit.trim() && !(e.unit ?? "").toLowerCase().includes(unit.trim().toLowerCase())) {
        return false;
      }
      if (uq) {
        if (parsedUid != null) {
          if (e.uid !== parsedUid) return false;
        } else {
          const uname = (e.username ?? "").toLowerCase();
          const uidStr = e.uid != null ? String(e.uid) : "";
          if (!uname.includes(uq) && uidStr !== uq) return false;
        }
      }
      if (
        q &&
        !e.message.toLowerCase().includes(q) &&
        !(e.unit ?? "").toLowerCase().includes(q) &&
        !(e.syslogIdentifier ?? "").toLowerCase().includes(q) &&
        !(e.username ?? "").toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [entries, scope, category, unit, userFilter, search]);

  const categoryCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const e of filtered) {
      counts[e.category] = (counts[e.category] ?? 0) + 1;
    }
    return Object.entries(counts).sort((a, b) => b[1] - a[1]);
  }, [filtered]);

  const doExport = async () => {
    setExportResult(null);
    try {
      const saved = await sentinelApi.exportJournalLogs({
        format: exportFormat,
        destPath: exportPath,
        minPriority: Number(priority),
        category: category === "ALL" ? undefined : category,
        unit: unit.trim() || undefined,
        search: search.trim() || undefined,
        sinceMinutes: Number(sinceMinutes),
        scope,
        uidFilter: parseUidInput(userFilter),
      });
      setExportResult(`Exported to ${saved}`);
    } catch (err) {
      setExportResult(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
            Journal Logs &amp; User Scope
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Streams system &amp; per-user systemd-journald events without duplicating logs · Journal disk:{" "}
            {retention?.diskUsage ?? "—"}
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => setExportOpen(true)}>
          <Download className="h-3.5 w-3.5" />
          Export JSON / CSV
        </Button>
      </div>

      {/* Scope Pills + User Quick Filter */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="group"
          aria-label="Journal Scope"
          className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--card)] p-1"
        >
          {(
            [
              { id: "all", label: "All Logs" },
              { id: "user", label: "User (--user)" },
              { id: "system", label: "System" },
            ] as const
          ).map((item) => {
            const active = scope === item.id;
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`journal-scope-${item.id}`}
                onClick={() => {
                  setScope(item.id);
                  runQuery({ scope: item.id });
                }}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  active
                    ? "bg-[var(--cta)] text-[var(--on-cta)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--card-hover)] hover:text-[var(--text-primary)]"
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {detectedUsers.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="inline-flex items-center gap-1 text-[var(--text-muted)]">
              <User className="h-3 w-3" /> Users:
            </span>
            {detectedUsers.map((u) => {
              const targetVal = u.uid != null ? String(u.uid) : u.label;
              const active = userFilter === targetVal || userFilter === u.label;
              return (
                <button
                  key={u.label}
                  type="button"
                  onClick={() => {
                    const next = active ? "" : targetVal;
                    setUserFilter(next);
                    runQuery({ userFilter: next });
                  }}
                  className={`rounded border px-2 py-0.5 font-mono transition-colors ${
                    active
                      ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "border-[var(--border)] bg-[var(--card)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {u.label} ({u.count})
                </button>
              );
            })}
          </div>
        )}
      </div>

      {categoryCounts.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {categoryCounts.map(([cat, count]) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(category === cat ? "ALL" : cat)}
              className={`rounded-md border px-2.5 py-1 text-[11px] font-medium tabular-nums ${
                category === cat
                  ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                  : "border-[var(--border)] bg-[var(--card)] text-[var(--text-primary)] hover:border-[var(--border-strong)]"
              }`}
            >
              {cat}: {count}
            </button>
          ))}
        </div>
      )}

      <Card>
        <CardHeader className="flex-wrap gap-2">
          <CardTitle className="flex items-center gap-2">
            <ScrollText className="h-3.5 w-3.5 text-[var(--accent)]" />
            Journal Stream ({filtered.length})
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-48">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-secondary)]" />
              <Input
                data-sentinel-search="true"
                placeholder="Search message (/)"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runQuery()}
                className="pl-8"
              />
            </div>
            <Input
              className="w-32 font-mono text-xs"
              placeholder="User or UID"
              value={userFilter}
              onChange={(e) => setUserFilter(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && runQuery()}
              aria-label="Filter by username or UID"
            />
            <Input
              className="w-32"
              placeholder="Unit (e.g. ssh)"
              value={unit}
              onChange={(e) => setUnit(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && runQuery()}
            />
            <Select value={category} onValueChange={setCategory}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Categories</SelectItem>
                <SelectItem value="Kernel">Kernel</SelectItem>
                <SelectItem value="Auth">Authentication</SelectItem>
                <SelectItem value="Firewall">Firewall</SelectItem>
                <SelectItem value="Dns">DNS</SelectItem>
                <SelectItem value="Vpn">VPN</SelectItem>
                <SelectItem value="NetworkManager">NetworkManager</SelectItem>
                <SelectItem value="Application">Application</SelectItem>
              </SelectContent>
            </Select>
            <Select value={priority} onValueChange={setPriority}>
              <SelectTrigger className="w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="3">Err (≤3)</SelectItem>
                <SelectItem value="4">Warn (≤4)</SelectItem>
                <SelectItem value="6">Info (≤6)</SelectItem>
                <SelectItem value="7">Debug (≤7)</SelectItem>
              </SelectContent>
            </Select>
            <Select value={sinceMinutes} onValueChange={setSinceMinutes}>
              <SelectTrigger className="w-24">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="15">Last 15m</SelectItem>
                <SelectItem value="60">Last 1h</SelectItem>
                <SelectItem value="360">Last 6h</SelectItem>
                <SelectItem value="1440">Last 24h</SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" variant="signal" onClick={() => runQuery()}>
              Query
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="max-h-[520px] overflow-y-auto rounded-md border border-[var(--border)] bg-[var(--bg)] divide-y divide-[var(--border)]">
            {filtered.length === 0 ? (
              <div className="py-10 text-center text-xs text-[var(--text-secondary)]">
                No journal entries match the active filters.
              </div>
            ) : (
              filtered.map((entry, idx) => {
                const userLabel =
                  entry.username ?? (entry.uid != null ? `uid:${entry.uid}` : "—");
                return (
                  <button
                    key={`${entry.cursor}-${idx}`}
                    type="button"
                    onClick={() => setSelectedEntry(entry)}
                    className="flex w-full items-start gap-2.5 px-3 py-2 text-left text-xs hover:bg-[var(--accent-soft)] transition-colors"
                  >
                    <span className="w-32 shrink-0 font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
                      {formatDateTime(entry.timestamp)}
                    </span>
                    <span className="w-20 shrink-0">
                      <StatusBadge
                        level={severityToLevel(entry.severity)}
                        label={entry.severity.toUpperCase()}
                      />
                    </span>
                    <span className="w-24 shrink-0 truncate font-mono text-[10px]">
                      <span
                        className={`mr-1 rounded px-1 py-0.5 uppercase ${
                          entry.scope === "user"
                            ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                            : "bg-[var(--card)] text-[var(--text-muted)]"
                        }`}
                      >
                        {entry.scope === "user" ? "usr" : "sys"}
                      </span>
                      <span className="text-[var(--text-primary)]">{userLabel}</span>
                    </span>
                    <span className="w-28 shrink-0 truncate font-mono text-[11px] text-[var(--accent)]">
                      {entry.unit ?? entry.syslogIdentifier ?? entry.category}
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-[var(--text-primary)]">
                      {entry.message}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </CardContent>
      </Card>

      <Dialog open={selectedEntry != null} onOpenChange={() => setSelectedEntry(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Journal Entry Details</DialogTitle>
            <DialogDescription>
              {selectedEntry
                ? `${formatDateTime(selectedEntry.timestamp)} · ${selectedEntry.category} · ${selectedEntry.severity}`
                : ""}
            </DialogDescription>
          </DialogHeader>
          {selectedEntry && (
            <div className="space-y-2 text-xs">
              <div className="grid grid-cols-2 gap-2 rounded border border-[var(--border)] bg-[var(--bg)] p-2.5 font-mono text-[11px]">
                <div>Unit: {selectedEntry.unit ?? "—"}</div>
                <div>Identifier: {selectedEntry.syslogIdentifier ?? "—"}</div>
                <div>
                  User / UID: {selectedEntry.username ?? "—"} (
                  {selectedEntry.uid != null ? selectedEntry.uid : "—"})
                </div>
                <div>Scope: {selectedEntry.scope ?? "—"}</div>
                <div>PID: {selectedEntry.pid ?? "—"}</div>
                <div>Priority: {selectedEntry.priority}</div>
              </div>
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-[11px] text-[var(--text-primary)]">
                {selectedEntry.message}
              </pre>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Export Filtered Journal Logs</DialogTitle>
            <DialogDescription>
              Exports bounded journal query output ({scope} scope) without modifying system logs.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Format</label>
              <Select
                value={exportFormat}
                onValueChange={(v) => {
                  const fmt = v as "json" | "csv";
                  setExportFormat(fmt);
                  setExportPath(
                    fmt === "json" ? "/tmp/strix-logs.json" : "/tmp/strix-logs.csv"
                  );
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="json">JSON</SelectItem>
                  <SelectItem value="csv">CSV</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">
                Destination File Path
              </label>
              <Input value={exportPath} onChange={(e) => setExportPath(e.target.value)} />
            </div>
            {exportResult && (
              <p className="text-[var(--accent)] font-mono text-[11px]">{exportResult}</p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setExportOpen(false)}>
              Close
            </Button>
            <Button variant="signal" onClick={() => void doExport()}>
              Export
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
