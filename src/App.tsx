import { useEffect, type ComponentType } from "react";
import { TooltipProvider } from "@/components/ui/separator";
import { AuthGate } from "@/components/auth/AuthGate";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { AppShell } from "@/components/layout/AppShell";
import { AlertsPage } from "@/pages/AlertsPage";
import { DashboardsPage } from "@/pages/DashboardsPage";
import { DockerPage } from "@/pages/DockerPage";
import { LogsPage } from "@/pages/LogsPage";
import { NetworkVpnPage } from "@/pages/NetworkVpnPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { SecurityPage } from "@/pages/SecurityPage";
import { ServicesPage } from "@/pages/ServicesPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { SystemPage } from "@/pages/SystemPage";
import { useSkopraStore } from "@/store/useSkopraStore";
import type { FeatureId, NavSection } from "@/types/telemetry";

const ROUTE_SPECS: Record<NavSection, { Component: ComponentType; feature?: FeatureId }> = {
  overview: { Component: OverviewPage },
  system: { Component: SystemPage },
  network: { Component: NetworkVpnPage },
  services: { Component: ServicesPage, feature: "serviceMonitoring" },
  security: { Component: SecurityPage, feature: "securityScanner" },
  docker: { Component: DockerPage, feature: "dockerLogs" },
  dashboards: { Component: DashboardsPage, feature: "dashboards" },
  logs: { Component: LogsPage, feature: "journalViewer" },
  alerts: { Component: AlertsPage },
  settings: { Component: SettingsPage },
};

export function App() {
  const activeSection = useSkopraStore((s) => s.activeSection);
  const bootstrap = useSkopraStore((s) => s.bootstrap);

  useEffect(() => {
    let cleanup: (() => void) | undefined;
    void bootstrap().then((fn) => {
      cleanup = fn;
    });
    return () => {
      cleanup?.();
    };
  }, [bootstrap]);

  const route = ROUTE_SPECS[activeSection] ?? ROUTE_SPECS.overview;
  const PageComponent = route.Component;

  return (
    <TooltipProvider delayDuration={200}>
      <AuthGate>
        <AppShell>
          {route.feature ? (
            <FeatureGate feature={route.feature}>
              <PageComponent />
            </FeatureGate>
          ) : (
            <PageComponent />
          )}
        </AppShell>
      </AuthGate>
    </TooltipProvider>
  );
}

export default App;
