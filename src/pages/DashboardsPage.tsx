import { useEffect, useState } from "react";
import { Copy, Pencil, Plus, Trash2 } from "lucide-react";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { DashboardGrid } from "@/components/dashboard/DashboardGrid";
import { PanelEditor } from "@/components/dashboard/PanelEditor";
import { RefreshPicker } from "@/components/dashboard/RefreshPicker";
import { TimeRangePicker } from "@/components/dashboard/TimeRangePicker";
import { VariableBar } from "@/components/dashboard/VariableBar";
import { useDashboardStore } from "@/store/useDashboardStore";
import { useFeature } from "@/store/useFeatureStore";
import type { DashboardDef, PanelDef } from "@/types/telemetry";

export function DashboardsPage() {
  const enabled = useFeature("dashboards");
  const catalog = useDashboardStore((s) => s.catalog);
  const dashboards = useDashboardStore((s) => s.dashboards);
  const activeDashboardId = useDashboardStore((s) => s.activeDashboardId);
  const timeRange = useDashboardStore((s) => s.timeRange);
  const refreshIntervalSecs = useDashboardStore((s) => s.refreshIntervalSecs);
  const variables = useDashboardStore((s) => s.variables);
  const panelResults = useDashboardStore((s) => s.panelResults);
  const loading = useDashboardStore((s) => s.loading);
  const error = useDashboardStore((s) => s.error);

  const loadAll = useDashboardStore((s) => s.loadAll);
  const setActiveDashboardId = useDashboardStore((s) => s.setActiveDashboardId);
  const setTimeRange = useDashboardStore((s) => s.setTimeRange);
  const setRefreshIntervalSecs = useDashboardStore((s) => s.setRefreshIntervalSecs);
  const setVariable = useDashboardStore((s) => s.setVariable);
  const runQueriesForDashboard = useDashboardStore((s) => s.runQueriesForDashboard);
  const saveDashboard = useDashboardStore((s) => s.saveDashboard);
  const duplicateDashboard = useDashboardStore((s) => s.duplicateDashboard);
  const deleteDashboard = useDashboardStore((s) => s.deleteDashboard);

  const [editMode, setEditMode] = useState(false);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingPanel, setEditingPanel] = useState<PanelDef | null>(null);
  const [newDashTitle, setNewDashTitle] = useState("");
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  useEffect(() => {
    if (enabled) {
      void loadAll();
    }
  }, [enabled, loadAll]);

  useEffect(() => {
    if (!enabled || refreshIntervalSecs <= 0) return;
    const id = window.setInterval(() => {
      void runQueriesForDashboard();
    }, refreshIntervalSecs * 1000);
    return () => window.clearInterval(id);
  }, [enabled, refreshIntervalSecs, runQueriesForDashboard]);

  const activeDash = dashboards.find((d) => d.id === activeDashboardId) ?? dashboards[0];

  const handleSavePanel = async (panel: PanelDef) => {
    if (!activeDash) return;
    const exists = activeDash.panels.some((p) => p.id === panel.id);
    const nextDash: DashboardDef = {
      ...activeDash,
      updatedAt: new Date().toISOString(),
      panels: exists
        ? activeDash.panels.map((p) => (p.id === panel.id ? panel : p))
        : [...activeDash.panels, panel],
    };
    await saveDashboard(nextDash);
  };

  const handleDeletePanel = async (panelId: string) => {
    if (!activeDash) return;
    await saveDashboard({
      ...activeDash,
      updatedAt: new Date().toISOString(),
      panels: activeDash.panels.filter((p) => p.id !== panelId),
    });
  };

  const handleCreateCustom = async () => {
    const title = newDashTitle.trim() || `Custom Dashboard ${dashboards.length + 1}`;
    const created: DashboardDef = {
      id: `custom-${Date.now()}`,
      title,
      builtin: false,
      updatedAt: new Date().toISOString(),
      panels: [
        {
          id: `cpu-${Date.now()}`,
          title: "CPU Usage %",
          panelType: "time-series",
          x: 0,
          y: 0,
          w: 6,
          h: 4,
          unit: "%",
          queries: [{ metric: "system_cpu_percent", labels: {}, alias: "CPU %" }],
          thresholds: [{ value: 80, tone: "warn", label: "80% warn" }],
        },
      ],
    };
    await saveDashboard(created);
    setNewDashTitle("");
    setEditMode(true);
  };

  return (
    <FeatureGate feature="dashboards">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              Grafana-Style Observability Dashboards
            </h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Queryable multi-series telemetry dashboards, template variables, and customizable panels
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {activeDash && (
              <StatusBadge
                level={activeDash.builtin ? "info" : "ok"}
                label={activeDash.builtin ? "Built-in" : "Custom"}
              />
            )}
            <TimeRangePicker value={timeRange} onChange={setTimeRange} />
            <RefreshPicker
              intervalSecs={refreshIntervalSecs}
              onIntervalChange={setRefreshIntervalSecs}
              onRefreshNow={() => void runQueriesForDashboard()}
              loading={loading}
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--card)] p-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={activeDash?.id ?? ""} onValueChange={setActiveDashboardId}>
              <SelectTrigger className="w-56 h-8 text-xs" aria-label="Select dashboard">
                <SelectValue placeholder="Choose dashboard" />
              </SelectTrigger>
              <SelectContent>
                {dashboards.map((d) => (
                  <SelectItem key={d.id} value={d.id}>
                    {d.title} {d.builtin ? "(Built-in)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            {activeDash && (
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  void duplicateDashboard(activeDash.id, `${activeDash.title} Copy`).then(() =>
                    setEditMode(true)
                  )
                }
              >
                <Copy className="h-3.5 w-3.5" />
                Duplicate
              </Button>
            )}

            {activeDash && !activeDash.builtin && (
              <>
                <Button
                  size="sm"
                  variant={editMode ? "default" : "outline"}
                  onClick={() => setEditMode((v) => !v)}
                >
                  <Pencil className="h-3.5 w-3.5" />
                  {editMode ? "Done Editing" : "Edit Panels"}
                </Button>
                {editMode && (
                  <Button
                    size="sm"
                    onClick={() => {
                      setEditingPanel(null);
                      setEditorOpen(true);
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add Panel
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setConfirmDeleteOpen(true)}
                  aria-label="Delete custom dashboard"
                >
                  <Trash2 className="h-3.5 w-3.5 text-[var(--crit)]" />
                </Button>
              </>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <Input
              value={newDashTitle}
              onChange={(e) => setNewDashTitle(e.target.value)}
              placeholder="New dashboard title..."
              className="h-8 w-44 text-xs"
            />
            <Button size="sm" variant="outline" onClick={() => void handleCreateCustom()}>
              <Plus className="h-3.5 w-3.5" />
              New
            </Button>
          </div>
        </div>

        <VariableBar catalog={catalog} variables={variables} onChange={setVariable} />

        {error && (
          <div className="rounded border border-[var(--crit-border)] bg-[var(--crit-soft)] px-3 py-2 text-xs text-[var(--crit)]">
            {error}
          </div>
        )}

        {activeDash ? (
          <DashboardGrid
            panels={activeDash.panels}
            panelResults={panelResults}
            catalog={catalog}
            editable={Boolean(editMode && !activeDash.builtin)}
            onEditPanel={(panel) => {
              setEditingPanel(panel);
              setEditorOpen(true);
            }}
            onDeletePanel={(id) => void handleDeletePanel(id)}
          />
        ) : (
          <div className="py-12 text-center text-xs text-[var(--text-secondary)]">
            Loading dashboards...
          </div>
        )}

        <PanelEditor
          key={editingPanel?.id ?? (editorOpen ? "new-panel" : "closed")}
          open={editorOpen}
          onOpenChange={setEditorOpen}
          initialPanel={editingPanel}
          catalog={catalog}
          onSave={(p) => void handleSavePanel(p)}
        />

        <ConfirmDialog
          open={confirmDeleteOpen}
          onOpenChange={setConfirmDeleteOpen}
          title={`Delete '${activeDash?.title ?? ""}'`}
          description="Removes this custom dashboard definition permanently. Built-in dashboards are never deleted."
          confirmLabel="Delete Dashboard"
          destructive
          onConfirm={() => {
            if (activeDash) void deleteDashboard(activeDash.id, true);
          }}
        />
      </div>
    </FeatureGate>
  );
}
