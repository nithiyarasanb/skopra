import { useState } from "react";
import { Sliders, Trash2 } from "lucide-react";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { useFeatureStore } from "@/store/useFeatureStore";
import type { FeatureId, FeatureStateDto } from "@/types/telemetry";

export function FeaturesSettings() {
  const features = useFeatureStore((s) => s.features);
  const busyFeature = useFeatureStore((s) => s.busyFeature);
  const lastError = useFeatureStore((s) => s.lastError);
  const setFeature = useFeatureStore((s) => s.setFeature);
  const deleteFeatureData = useFeatureStore((s) => s.deleteFeatureData);

  const [pendingToggle, setPendingToggle] = useState<{
    feature: FeatureStateDto;
    nextEnabled: boolean;
  } | null>(null);
  const [pendingDelete, setPendingDelete] = useState<FeatureStateDto | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const confirmToggle = async () => {
    if (!pendingToggle) return;
    const { feature, nextEnabled } = pendingToggle;
    setFeedback(null);
    try {
      await setFeature(feature.id, nextEnabled, true);
      setFeedback(
        `${feature.label} ${nextEnabled ? "enabled" : "disabled"}. Background collectors updated without restart.`
      );
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  const confirmDelete = async (id: FeatureId, label: string) => {
    setFeedback(null);
    try {
      const deleted = await deleteFeatureData(id, true);
      setFeedback(`Deleted ${deleted} stored SQLite rows for ${label}.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <Card data-testid="features-settings-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Sliders className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span className="uppercase tracking-wide text-[11px]">Features</span>
        </CardTitle>
        <StatusBadge
          level="info"
          label={`${features.filter((f) => f.enabled).length} / ${features.length} On`}
        />
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-[var(--text-secondary)]">
          Disabled modules stay completely idle: no background polling, no tray entries, no notification popups, and IPC calls refuse cleanly until enabled. Existing SQLite history stays intact unless you explicitly choose Delete data.
        </p>

        {(feedback || lastError) && (
          <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
            {feedback ?? lastError}
          </div>
        )}

        <div className="space-y-2">
          {features.map((feat) => (
            <div
              key={feat.id}
              data-testid={`feature-row-${feat.id}`}
              className="flex flex-col justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-semibold text-[var(--text-primary)]">{feat.label}</span>
                    <StatusBadge
                      level={feat.enabled ? "ok" : "muted"}
                      label={feat.enabled ? "On" : "Off"}
                    />
                  </div>
                  <p className="text-[11px] text-[var(--text-secondary)]">{feat.description}</p>
                </div>
                <Switch
                  tone="signal"
                  checked={feat.enabled}
                  disabled={busyFeature === feat.id}
                  aria-label={`Toggle ${feat.label}`}
                  data-testid={`feature-switch-${feat.id}`}
                  onCheckedChange={(checked) =>
                    setPendingToggle({ feature: feat, nextEnabled: checked })
                  }
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-2 text-[10px] text-[var(--text-secondary)]">
                <span className="truncate">
                  {feat.resourceNote}
                  {feat.requires ? ` · ${feat.requires}` : ""}
                </span>
                {feat.id !== "dashboards" && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-[10px] text-[var(--crit)]"
                    onClick={() => setPendingDelete(feat)}
                    data-testid={`feature-delete-${feat.id}`}
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete data
                  </Button>
                )}
              </div>
            </div>
          ))}
        </div>
      </CardContent>

      <ConfirmDialog
        open={pendingToggle != null}
        onOpenChange={(open) => !open && setPendingToggle(null)}
        title={
          pendingToggle
            ? `${pendingToggle.nextEnabled ? "Enable" : "Disable"} ${pendingToggle.feature.label}?`
            : "Confirm Feature Change"
        }
        description={
          pendingToggle?.nextEnabled
            ? `Starts background collection and exposes ${pendingToggle.feature.label} views immediately without restarting Skopra. (${pendingToggle.feature.resourceNote})`
            : `Stops ${pendingToggle?.feature.label ?? ""} collectors within 2s, hides its sidebar/tray UI, and blocks related IPC commands. Historical rows remain safe.`
        }
        confirmLabel={pendingToggle?.nextEnabled ? "Enable Module" : "Disable Module"}
        onConfirm={() => void confirmToggle()}
      />

      <ConfirmDialog
        open={pendingDelete != null}
        onOpenChange={(open) => !open && setPendingDelete(null)}
        title={`Delete Stored Data for ${pendingDelete?.label ?? ""}?`}
        description="Permanently deletes stored SQLite history rows belonging to this feature module. Configuration and local auth are preserved."
        confirmLabel="Delete Stored Data"
        destructive
        onConfirm={() => {
          if (pendingDelete) {
            void confirmDelete(pendingDelete.id, pendingDelete.label);
          }
        }}
      />
    </Card>
  );
}
