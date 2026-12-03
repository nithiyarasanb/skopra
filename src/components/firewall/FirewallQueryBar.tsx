import { useState } from "react";
import { Download, Layers, Play, RotateCcw, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const QUERY_PRESETS: Array<{ label: string; query: string }> = [
  { label: "All Events", query: "" },
  { label: "Blocked", query: '{action="BLOCK"}' },
  { label: "SSH (22)", query: '{action="BLOCK"} dpt=22' },
  { label: "High Ports >=1024", query: "dpt>=1024" },
  { label: "Public Only", query: "private=false" },
  { label: "TCP SYN", query: 'flags=~"SYN"' },
];

export function FirewallQueryBar({
  query,
  hours,
  loading,
  queryError,
  totalMatched,
  onQueryChange,
  onHoursChange,
  onRun,
  onExport,
  onPinToDashboard,
  canPin,
}: {
  query: string;
  hours: number;
  loading: boolean;
  queryError: string | null;
  totalMatched: number;
  onQueryChange: (q: string) => void;
  onHoursChange: (hours: number) => void;
  onRun: (overrideQuery?: string, overrideHours?: number) => void;
  onExport: (format: "json" | "csv" | "log", targetPath: string) => Promise<void>;
  onPinToDashboard?: () => void;
  canPin?: boolean;
}) {
  const [exportOpen, setExportOpen] = useState(false);
  const [exportFormat, setExportFormat] = useState<"json" | "csv" | "log">("json");
  const [exportPath, setExportPath] = useState("/tmp/skopra-firewall-export.json");
  const [builderAction, setBuilderAction] = useState<string>("ANY");
  const [builderProto, setBuilderProto] = useState<string>("ANY");
  const [builderPort, setBuilderPort] = useState<string>("");

  const applyBuilder = (nextAct = builderAction, nextProto = builderProto, nextPort = builderPort) => {
    const labels: string[] = [];
    if (nextAct !== "ANY") labels.push(`action="${nextAct}"`);
    if (nextProto !== "ANY") labels.push(`proto="${nextProto}"`);
    const parts: string[] = [];
    if (labels.length > 0) parts.push(`{${labels.join(", ")}}`);
    if (nextPort.trim() && /^\d+$/.test(nextPort.trim())) {
      parts.push(`dpt=${nextPort.trim()}`);
    }
    const q = parts.join(" ");
    onQueryChange(q);
    onRun(q);
  };

  return (
    <div
      data-testid="firewall-query-bar"
      className="skopra-card rounded-[var(--ui-radius-card)] border border-[var(--border)] bg-[var(--card)] p-3.5 space-y-3"
    >
      {/* Presets + Builder Quick Pickers */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {QUERY_PRESETS.map((preset) => {
            const active = query.trim() === preset.query;
            return (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  onQueryChange(preset.query);
                  onRun(preset.query);
                }}
                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition-colors ${
                  active
                    ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                    : "border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <Select
            value={builderAction}
            onValueChange={(v) => {
              setBuilderAction(v);
              applyBuilder(v, builderProto, builderPort);
            }}
          >
            <SelectTrigger className="h-7 w-24 text-[11px] bg-[var(--bg)]" aria-label="Builder action">
              <SelectValue placeholder="Action" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="ANY">Any Action</SelectItem>
              <SelectItem value="BLOCK">BLOCK</SelectItem>
              <SelectItem value="ALLOW">ALLOW</SelectItem>
              <SelectItem value="AUDIT">AUDIT</SelectItem>
            </SelectContent>
          </Select>

          <Select
            value={builderProto}
            onValueChange={(v) => {
              setBuilderProto(v);
              applyBuilder(builderAction, v, builderPort);
            }}
          >
            <SelectTrigger className="h-7 w-24 text-[11px] bg-[var(--bg)]" aria-label="Builder protocol">
              <SelectValue placeholder="Proto" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="ANY">Any Proto</SelectItem>
              <SelectItem value="TCP">TCP</SelectItem>
              <SelectItem value="UDP">UDP</SelectItem>
              <SelectItem value="ICMP">ICMP</SelectItem>
            </SelectContent>
          </Select>

          <Input
            placeholder="dpt e.g. 22"
            value={builderPort}
            onChange={(e) => setBuilderPort(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                applyBuilder(builderAction, builderProto, builderPort);
              }
            }}
            className="h-7 w-24 text-[11px] font-mono bg-[var(--bg)]"
            aria-label="Builder port"
          />
        </div>
      </div>

      {/* Grafana Explore Code Query Input */}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onRun();
        }}
      >
        <div className="relative flex-1 min-w-[260px]">
          <Terminal className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--accent)]" />
          <Input
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            data-testid="firewall-logql-input"
            placeholder='{action="BLOCK", country="DE"} dpt>=22 proto=~"TCP|UDP" |= "SYN"'
            className="pl-8 font-mono text-xs bg-[var(--bg)]"
            aria-label="Firewall LogQL query"
          />
        </div>

        <Select
          value={String(hours)}
          onValueChange={(v) => {
            const h = Number(v);
            onHoursChange(h);
            onRun(query, h);
          }}
        >
          <SelectTrigger className="h-8 w-24 text-xs bg-[var(--bg)]" aria-label="Explorer window">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="1">Last 1h</SelectItem>
            <SelectItem value="6">Last 6h</SelectItem>
            <SelectItem value="24">Last 24h</SelectItem>
            <SelectItem value="168">Last 7d</SelectItem>
          </SelectContent>
        </Select>

        <Button type="submit" size="sm" variant="signal" disabled={loading} data-testid="firewall-run-query-btn">
          <Play className="h-3.5 w-3.5" />
          {loading ? "Running..." : "Run Query"}
        </Button>

        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => {
            setBuilderAction("ANY");
            setBuilderProto("ANY");
            setBuilderPort("");
            onQueryChange("");
            onRun("");
          }}
          title="Reset query"
        >
          <RotateCcw className="h-3.5 w-3.5" />
        </Button>

        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => setExportOpen((v) => !v)}
          data-testid="firewall-export-toggle"
        >
          <Download className="h-3.5 w-3.5" />
          Export
        </Button>

        {canPin && onPinToDashboard && (
          <Button type="button" size="sm" variant="outline" onClick={onPinToDashboard}>
            <Layers className="h-3.5 w-3.5" />
            Pin
          </Button>
        )}
      </form>

      {/* Helper syntax hint & live match count */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
        <span className="font-mono truncate">
          Syntax: <code className="text-[var(--text-primary)]">{'{action="BLOCK", country="US"}'}</code>{" "}
          <code className="text-[var(--text-primary)]">dpt=22</code>{" "}
          <code className="text-[var(--text-primary)]">asn=13335</code>{" "}
          <code className="text-[var(--text-primary)]">|= "SYN"</code>{" "}
          <code className="text-[var(--text-primary)]">OR</code>
        </span>
        <span className="font-mono tabular-nums text-[var(--text-primary)]" data-testid="firewall-matched-count">
          {totalMatched} matched events
        </span>
      </div>

      {queryError && (
        <div
          role="alert"
          data-testid="firewall-query-error"
          className="rounded-md border border-[var(--crit)] bg-[var(--crit-soft)] px-3 py-2 font-mono text-[11px] text-[var(--crit)]"
        >
          Query parse error: {queryError}
        </div>
      )}

      {exportOpen && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-[var(--border)] bg-[var(--bg)] p-2.5 text-xs">
          <Select
            value={exportFormat}
            onValueChange={(v) => {
              const fmt = v as "json" | "csv" | "log";
              setExportFormat(fmt);
              setExportPath(`/tmp/skopra-firewall-export.${fmt}`);
            }}
          >
            <SelectTrigger className="h-7 w-24 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="json">JSON</SelectItem>
              <SelectItem value="csv">CSV</SelectItem>
              <SelectItem value="log">.log (Raw)</SelectItem>
            </SelectContent>
          </Select>
          <Input
            value={exportPath}
            onChange={(e) => setExportPath(e.target.value)}
            className="h-7 flex-1 min-w-[200px] font-mono text-[11px]"
            aria-label="Export file path"
          />
          <Button
            type="button"
            size="sm"
            variant="signal"
            onClick={() => void onExport(exportFormat, exportPath)}
          >
            Save File
          </Button>
        </div>
      )}
    </div>
  );
}
