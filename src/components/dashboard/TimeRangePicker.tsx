import { useState } from "react";
import { Clock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { DashboardTimeRange, TimeRangePreset } from "@/store/useDashboardStore";

const PRESETS: Array<{ id: TimeRangePreset; label: string }> = [
  { id: "15m", label: "Last 15m" },
  { id: "1h", label: "Last 1h" },
  { id: "6h", label: "Last 6h" },
  { id: "24h", label: "Last 24h" },
  { id: "7d", label: "Last 7d" },
  { id: "custom", label: "Custom range" },
];

export function TimeRangePicker({
  value,
  onChange,
}: {
  value: DashboardTimeRange;
  onChange: (next: DashboardTimeRange) => void;
}) {
  const [fromLocal, setFromLocal] = useState(
    () => value.customFrom ?? new Date(Date.now() - 3600_000).toISOString().slice(0, 16)
  );
  const [toLocal, setToLocal] = useState(
    () => value.customTo ?? new Date().toISOString().slice(0, 16)
  );

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        value={value.preset}
        onValueChange={(v) => {
          const preset = v as TimeRangePreset;
          if (preset === "custom") {
            onChange({ preset, customFrom: fromLocal, customTo: toLocal });
          } else {
            onChange({ preset });
          }
        }}
      >
        <SelectTrigger className="w-32 h-8 text-xs" aria-label="Dashboard time range">
          <span className="flex items-center gap-1.5">
            <Clock className="h-3.5 w-3.5 text-[var(--accent)]" />
            <SelectValue placeholder="Range" />
          </span>
        </SelectTrigger>
        <SelectContent>
          {PRESETS.map((p) => (
            <SelectItem key={p.id} value={p.id}>
              {p.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      {value.preset === "custom" && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Input
            type="datetime-local"
            value={fromLocal}
            onChange={(e) => setFromLocal(e.target.value)}
            className="h-8 w-44 text-xs"
            aria-label="Custom range start"
          />
          <span className="text-xs text-[var(--text-secondary)]">to</span>
          <Input
            type="datetime-local"
            value={toLocal}
            onChange={(e) => setToLocal(e.target.value)}
            className="h-8 w-44 text-xs"
            aria-label="Custom range end"
          />
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              onChange({ preset: "custom", customFrom: fromLocal, customTo: toLocal })
            }
          >
            Apply
          </Button>
        </div>
      )}
    </div>
  );
}
