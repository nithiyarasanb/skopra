import { useState } from "react";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { MetricCatalogEntry, PanelDef, PanelType } from "@/types/telemetry";
import { PANEL_TYPE_LABELS } from "./panelRegistry";

export function PanelEditor({
  open,
  onOpenChange,
  initialPanel,
  catalog,
  onSave,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialPanel: PanelDef | null;
  catalog: MetricCatalogEntry[];
  onSave: (panel: PanelDef) => void;
}) {
  const defaultMetric = catalog[0]?.name ?? "system_cpu_percent";
  const [title, setTitle] = useState(initialPanel?.title ?? "New Metric Panel");
  const [panelType, setPanelType] = useState<PanelType>(
    initialPanel?.panelType ?? "time-series"
  );
  const [widthCols, setWidthCols] = useState<number>(initialPanel?.w ?? 6);
  const [metric, setMetric] = useState(initialPanel?.queries[0]?.metric ?? defaultMetric);
  const [alias, setAlias] = useState(initialPanel?.queries[0]?.alias ?? "");
  const [labelKey, setLabelKey] = useState(
    Object.keys(initialPanel?.queries[0]?.labels ?? {})[0] ?? ""
  );
  const [labelVal, setLabelVal] = useState(
    Object.values(initialPanel?.queries[0]?.labels ?? {})[0] ?? ""
  );
  const [warnThreshold, setWarnThreshold] = useState<string>(
    initialPanel?.thresholds.find((t) => t.tone === "warn")?.value.toString() ?? ""
  );

  const selectedCatalog = catalog.find((c) => c.name === metric);

  const handleSave = () => {
    const labels: Record<string, string> = {};
    if (labelKey.trim() && labelVal.trim()) {
      labels[labelKey.trim()] = labelVal.trim();
    }
    const thresholds = warnThreshold.trim()
      ? [{ value: Number(warnThreshold), tone: "warn", label: `${warnThreshold} warn` }]
      : [];
    const next: PanelDef = {
      id: initialPanel?.id ?? `panel-${Date.now()}`,
      title: title.trim() || selectedCatalog?.description || metric,
      panelType,
      x: initialPanel?.x ?? 0,
      y: initialPanel?.y ?? 0,
      w: widthCols,
      h: initialPanel?.h ?? 4,
      unit: selectedCatalog?.unit ?? initialPanel?.unit ?? "",
      queries: [{ metric, labels, alias: alias.trim() || null }],
      thresholds,
    };
    onSave(next);
    onOpenChange(false);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{initialPanel ? "Edit Panel" : "Add Panel"}</DialogTitle>
          <DialogDescription>
            Choose a visualization, select an enabled metric from the catalog, and configure label filters.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 text-xs">
          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">Panel Title</label>
            <Input value={title} onChange={(e) => setTitle(e.target.value)} />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Panel Type</label>
              <Select value={panelType} onValueChange={(v) => setPanelType(v as PanelType)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {PANEL_TYPE_LABELS.map((pt) => (
                    <SelectItem key={pt.id} value={pt.id}>
                      {pt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Grid Width</label>
              <Select value={String(widthCols)} onValueChange={(v) => setWidthCols(Number(v))}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="3">3 cols (Quarter)</SelectItem>
                  <SelectItem value="4">4 cols (Third)</SelectItem>
                  <SelectItem value="6">6 cols (Half)</SelectItem>
                  <SelectItem value="12">12 cols (Full)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">Metric</label>
            <Select value={metric} onValueChange={setMetric}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {catalog.map((m) => (
                  <SelectItem key={m.name} value={m.name}>
                    {m.name} ({m.unit})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {selectedCatalog && (
              <p className="mt-1 text-[11px] text-[var(--text-secondary)]">
                {selectedCatalog.description}
              </p>
            )}
          </div>

          <div className="grid grid-cols-3 gap-2">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Label Key</label>
              <Input
                value={labelKey}
                onChange={(e) => setLabelKey(e.target.value)}
                placeholder="service / iface"
              />
            </div>
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Label Value / $var</label>
              <Input
                value={labelVal}
                onChange={(e) => setLabelVal(e.target.value)}
                placeholder="$service"
              />
            </div>
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Warn Threshold</label>
              <Input
                type="number"
                value={warnThreshold}
                onChange={(e) => setWarnThreshold(e.target.value)}
                placeholder="80"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[var(--text-secondary)]">Series Alias (optional)</label>
            <Input value={alias} onChange={(e) => setAlias(e.target.value)} placeholder="CPU %" />
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={handleSave}>Save Panel</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
