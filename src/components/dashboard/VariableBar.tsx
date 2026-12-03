import { useMemo } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { DashboardVariables } from "@/store/useDashboardStore";
import type { MetricCatalogEntry } from "@/types/telemetry";

export function VariableBar({
  catalog,
  variables,
  onChange,
}: {
  catalog: MetricCatalogEntry[];
  variables: DashboardVariables;
  onChange: (key: keyof DashboardVariables, value: string) => void;
}) {
  const options = useMemo(() => {
    const collect = (key: keyof DashboardVariables) => {
      const set = new Set<string>();
      for (const entry of catalog) {
        for (const v of entry.knownLabels[key] ?? []) {
          if (v) set.add(v);
        }
      }
      return Array.from(set).sort();
    };
    return {
      host: collect("host"),
      service: collect("service"),
      iface: collect("iface"),
      target: collect("target"),
    };
  }, [catalog]);

  const fields: Array<{ key: keyof DashboardVariables; label: string; allowAll?: boolean }> = [
    { key: "host", label: "$host" },
    { key: "service", label: "$service", allowAll: true },
    { key: "iface", label: "$iface", allowAll: true },
    { key: "target", label: "$target", allowAll: true },
  ];

  return (
    <div
      data-testid="dashboard-variable-bar"
      className="flex flex-wrap items-center gap-3 rounded-lg border border-[var(--border)] bg-[var(--panel-bg)] px-3 py-2 text-xs"
    >
      {fields.map((f) => {
        const vals = options[f.key];
        return (
          <div key={f.key} className="flex items-center gap-1.5">
            <span className="font-mono text-[11px] font-medium text-[var(--text-secondary)]">
              {f.label}
            </span>
            <Select
              value={variables[f.key]}
              onValueChange={(v) => onChange(f.key, v)}
            >
              <SelectTrigger className="h-7 w-36 text-[11px]" aria-label={`Variable ${f.label}`}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {f.allowAll && <SelectItem value="*">All (*)</SelectItem>}
                {vals.length === 0 && !f.allowAll && (
                  <SelectItem value={variables[f.key]}>{variables[f.key]}</SelectItem>
                )}
                {vals.map((val) => (
                  <SelectItem key={val} value={val}>
                    {val}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        );
      })}
    </div>
  );
}
