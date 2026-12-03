import { Download, Pause, Play, RotateCcw, ArrowDownToLine } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { ContainerLogTabState } from "@/store/useDockerLogStore";

export function LogToolbar({
  tab,
  totalLines,
  onRestartWithParams,
  onTogglePause,
  onUpdateOptions,
  onJumpBottom,
  onClear,
  onOpenExport,
}: {
  tab: ContainerLogTabState;
  totalLines: number;
  onRestartWithParams: (patch: { tail?: number; since?: string; regexFilter?: string }) => void;
  onTogglePause: () => void;
  onUpdateOptions: (
    patch: Partial<
      Pick<
        ContainerLogTabState,
        "regexFilter" | "showStdout" | "showStderr" | "showTimestamps" | "autoScroll" | "wrapLines" | "jsonExpand"
      >
    >
  ) => void;
  onJumpBottom: () => void;
  onClear: () => void;
  onOpenExport: () => void;
}) {
  return (
    <div className="space-y-2 border-b border-[var(--border)] bg-[var(--bg-elevated)] p-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Select
            value={String(tab.tail)}
            onValueChange={(v) => onRestartWithParams({ tail: Number(v) })}
          >
            <SelectTrigger className="h-7 w-24 text-[11px]" aria-label="Tail lines">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="100">tail 100</SelectItem>
              <SelectItem value="200">tail 200</SelectItem>
              <SelectItem value="500">tail 500</SelectItem>
              <SelectItem value="1000">tail 1000</SelectItem>
            </SelectContent>
          </Select>

          <Select
            value={tab.since || "live"}
            onValueChange={(v) => onRestartWithParams({ since: v === "live" ? "" : v })}
          >
            <SelectTrigger className="h-7 w-24 text-[11px]" aria-label="Since window">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="live">Tail only</SelectItem>
              <SelectItem value="15m">Since 15m</SelectItem>
              <SelectItem value="1h">Since 1h</SelectItem>
              <SelectItem value="6h">Since 6h</SelectItem>
            </SelectContent>
          </Select>

          <button
            type="button"
            onClick={() => onUpdateOptions({ showStdout: !tab.showStdout })}
            className={`h-7 rounded border px-2 font-mono text-[11px] ${
              tab.showStdout
                ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                : "border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)]"
            }`}
          >
            stdout
          </button>
          <button
            type="button"
            onClick={() => onUpdateOptions({ showStderr: !tab.showStderr })}
            className={`h-7 rounded border px-2 font-mono text-[11px] ${
              tab.showStderr
                ? "border-[var(--crit-border)] bg-[var(--crit-soft)] text-[var(--crit)]"
                : "border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)]"
            }`}
          >
            stderr
          </button>
          <button
            type="button"
            onClick={() => onUpdateOptions({ showTimestamps: !tab.showTimestamps })}
            className={`h-7 rounded border px-2 text-[11px] ${
              tab.showTimestamps
                ? "border-[var(--accent)] text-[var(--text-primary)]"
                : "border-[var(--border)] text-[var(--text-secondary)]"
            }`}
          >
            Time
          </button>
          <button
            type="button"
            onClick={() => onUpdateOptions({ wrapLines: !tab.wrapLines })}
            className={`h-7 rounded border px-2 text-[11px] ${
              tab.wrapLines
                ? "border-[var(--accent)] text-[var(--text-primary)]"
                : "border-[var(--border)] text-[var(--text-secondary)]"
            }`}
          >
            Wrap
          </button>
          <button
            type="button"
            onClick={() => onUpdateOptions({ jsonExpand: !tab.jsonExpand })}
            className={`h-7 rounded border px-2 text-[11px] ${
              tab.jsonExpand
                ? "border-[var(--accent)] text-[var(--text-primary)]"
                : "border-[var(--border)] text-[var(--text-secondary)]"
            }`}
          >
            JSON
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="sm"
            variant={tab.paused ? "signal" : "outline"}
            onClick={onTogglePause}
            className="h-7 px-2.5 text-[11px]"
          >
            {tab.paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
            {tab.paused ? "Resume" : "Pause"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={onJumpBottom}
            className="h-7 px-2 text-[11px]"
            title="Jump to latest log line"
          >
            <ArrowDownToLine className="h-3 w-3" />
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={onClear}
            className="h-7 px-2 text-[11px]"
            title="Clear in-memory buffer"
          >
            <RotateCcw className="h-3 w-3" />
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={onOpenExport}
            disabled={totalLines === 0}
            className="h-7 px-2.5 text-[11px]"
          >
            <Download className="h-3 w-3" />
            Export
          </Button>
        </div>
      </div>

      <Input
        value={tab.regexFilter}
        maxLength={200}
        onChange={(e) => onUpdateOptions({ regexFilter: e.target.value })}
        placeholder="Filter or /regex/"
        className="h-7 w-full font-mono text-[11px]"
        aria-label="Docker log regex filter"
      />
    </div>
  );
}
