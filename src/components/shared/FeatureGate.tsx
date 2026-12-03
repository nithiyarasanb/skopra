import type { ReactNode } from "react";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { FeatureId } from "@/types/telemetry";

interface FeatureGateProps {
  feature: FeatureId;
  children: ReactNode;
  compact?: boolean;
}

export function FeatureGate({ feature, children, compact = false }: FeatureGateProps) {
  const def = useFeatureStore((s) => s.features.find((f) => f.id === feature));
  const setActiveSection = useSentinelStore((s) => s.setActiveSection);

  if (def?.enabled) {
    return <>{children}</>;
  }

  if (compact) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 rounded-md border border-dashed border-[var(--border)] bg-[var(--bg)] p-4 text-center text-xs text-[var(--text-secondary)]">
        <Lock className="h-4 w-4 text-[var(--text-muted)]" />
        <p className="font-medium text-[var(--text-primary)]">
          {def?.label ?? feature} is disabled
        </p>
        <p className="text-[11px] text-[var(--text-secondary)]">
          Enable it in Settings → Features to collect and display this module.
        </p>
        <Button size="sm" variant="outline" onClick={() => setActiveSection("settings")}>
          Open Features Settings
        </Button>
      </div>
    );
  }

  return (
    <Card className="mx-auto mt-10 max-w-lg">
      <CardHeader className="block space-y-1">
        <CardTitle className="flex items-center gap-2 text-base">
          <Lock className="h-4 w-4 text-[var(--accent)]" />
          <span>{def?.label ?? feature} Disabled</span>
        </CardTitle>
        <p className="text-xs text-[var(--text-secondary)]">
          This optional module is currently off. No background collectors, tray entries, or
          notifications run for it while disabled.
        </p>
      </CardHeader>
      <CardContent className="space-y-3 text-xs text-[var(--text-secondary)]">
        {def?.requires && (
          <p>
            <strong className="text-[var(--text-primary)]">Requirements:</strong> {def.requires}
          </p>
        )}
        <Button onClick={() => setActiveSection("settings")}>Enable in Settings → Features</Button>
      </CardContent>
    </Card>
  );
}
