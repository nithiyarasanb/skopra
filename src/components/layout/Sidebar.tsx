import { Lock } from "lucide-react";
import { SkopraLogo } from "@/components/shared/SkopraLogo";
import { getVisibleNavItems, NAV_ITEMS } from "@/lib/navRegistry";
import { isSmoothTheme } from "@/lib/themes";
import { cn } from "@/lib/utils";
import { useAuthStore } from "@/store/useAuthStore";
import { useFeatureStore } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";

export { NAV_ITEMS };

export function Sidebar() {
  const activeSection = useSkopraStore((s) => s.activeSection);
  const setActiveSection = useSkopraStore((s) => s.setActiveSection);
  const alerts = useSkopraStore((s) => s.alerts);
  const network = useSkopraStore((s) => s.network);
  const vpnSessions = useSkopraStore((s) => s.vpnSessions);
  const services = useSkopraStore((s) => s.services);
  const dockerContainers = useSkopraStore((s) => s.dockerContainers);
  const system = useSkopraStore((s) => s.system);
  const theme = useSkopraStore((s) => s.theme);
  const features = useFeatureStore((s) => s.features);
  const lock = useAuthStore((s) => s.lock);
  const authRequired = useAuthStore((s) => s.required);

  const visibleItems = getVisibleNavItems(features);

  const activeAlertsCount = alerts.filter((a) => a.state === "active").length;
  const criticalCount = alerts.filter(
    (a) => a.state === "active" && a.severity === "critical"
  ).length;

  const connectedVpns =
    network?.vpnConnections.filter((v) => v.state.toLowerCase() === "connected") ?? [];
  const vpnActive =
    connectedVpns.length > 0 || vpnSessions.some((v) => v.state === "connected");
  const openVpn3Active =
    connectedVpns.some((v) => v.provider.toLowerCase().includes("openvpn3")) ||
    vpnSessions.some((v) => v.state === "connected");
  const failedServicesCount = services.filter((s) => s.activeState === "failed").length;
  const unhealthyContainersCount = dockerContainers.filter(
    (c) => c.health === "unhealthy" || c.state === "dead"
  ).length;

  const osLabel = system ? `${system.host.osName} ${system.host.osVersion}` : "Ubuntu 26.04";
  const smooth = isSmoothTheme(theme);

  return (
    <aside className="skopra-surface relative z-10 flex w-56 shrink-0 flex-col border-r border-[var(--border)] bg-[var(--bg-elevated)] select-none">
      <div className="flex h-14 items-center gap-2.5 border-b border-[var(--border)] px-4">
        <SkopraLogo size={28} tone="signal" variant="mark" />
        <div className="min-w-0">
          <div className="truncate text-sm font-bold tracking-[0.14em] text-[var(--brand,var(--text-primary))] font-display">
            SKOPRA
          </div>
          <div className="truncate text-[10px] text-[var(--text-muted)]">{osLabel}</div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3" aria-label="Primary navigation">
        {visibleItems.map((item) => {
          const active = activeSection === item.id;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveSection(item.id)}
              title={item.shortcut ? `${item.label} (shortcut ${item.shortcut})` : item.label}
              className={cn(
                "flex w-full items-center justify-between rounded-[var(--ui-radius-nav)] px-2.5 py-2 text-xs font-medium transition-colors",
                active
                  ? "bg-[var(--nav-active-bg)] text-[var(--nav-active-fg)] font-semibold border border-[var(--nav-active-border)]"
                  : "text-[var(--text-secondary)] hover:bg-[var(--card-hover)] hover:text-[var(--text-primary)] border border-transparent"
              )}
            >
              <span className="flex items-center gap-2.5 truncate">
                {smooth ? (
                  <Icon
                    className={cn(
                      "h-4 w-4 shrink-0",
                      active ? "text-[var(--nav-active-fg)]" : "text-[var(--text-muted)]"
                    )}
                    aria-hidden="true"
                  />
                ) : (
                  <span
                    className={cn(
                      "h-2 w-2 shrink-0 rounded-full",
                      active
                        ? "bg-[var(--cta)]"
                        : item.id === "alerts" && criticalCount > 0
                          ? "bg-[var(--crit)]"
                          : item.id === "services" && failedServicesCount > 0
                            ? "bg-[var(--crit)]"
                            : item.id === "docker" && unhealthyContainersCount > 0
                              ? "bg-[var(--warn)]"
                              : item.id === "network" && vpnActive
                                ? openVpn3Active
                                  ? theme === "orange"
                                    ? "border border-[var(--accent)] bg-transparent"
                                    : "bg-[var(--ovpn3)]"
                                  : "bg-[var(--ok)]"
                                : "bg-[var(--text-muted)]/50"
                    )}
                    aria-hidden="true"
                  />
                )}
                <span className="truncate">{item.label}</span>
              </span>
              <span className="flex items-center gap-1.5">
                {smooth && item.id === "services" && failedServicesCount > 0 && (
                  <span className="h-2 w-2 rounded-full bg-[var(--crit)]" />
                )}
                {item.id === "alerts" && activeAlertsCount > 0 && (
                  <span
                    className={cn(
                      "rounded-full px-1.5 py-0 text-[10px] font-semibold tabular-nums border",
                      criticalCount > 0
                        ? "bg-[var(--crit-soft)] text-[var(--crit)] border-[var(--crit-border)]"
                        : "bg-[var(--warn-soft)] text-[var(--warn)] border-[var(--warn-border)]"
                    )}
                  >
                    {activeAlertsCount}
                  </span>
                )}
              </span>
            </button>
          );
        })}
      </nav>

      {authRequired && (
        <div className="border-t border-[var(--border)] px-3 py-2.5">
          <button
            type="button"
            onClick={() => void lock()}
            data-testid="sidebar-lock-button"
            className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--card-hover)] hover:text-[var(--text-primary)]"
          >
            <span className="flex items-center gap-2">
              <Lock className="h-3.5 w-3.5 text-[var(--text-muted)]" />
              <span>Lock</span>
            </span>
            <kbd className="font-mono text-[10px] text-[var(--text-muted)]">Ctrl+L</kbd>
          </button>
        </div>
      )}
    </aside>
  );
}
