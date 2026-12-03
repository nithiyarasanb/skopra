import { Route, Wifi } from "lucide-react";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Switch } from "@/components/ui/switch";
import { Button } from "@/components/ui/button";

export function FlowLegendBar({
  showDownBridges,
  onShowDownBridgesChange,
  hideVeth,
  onHideVethChange,
  animatePulse,
  onAnimatePulseChange,
  routeCount,
  onToggleRoutes,
  routesOpen,
}: {
  showDownBridges: boolean;
  onShowDownBridgesChange: (v: boolean) => void;
  hideVeth: boolean;
  onHideVethChange: (v: boolean) => void;
  animatePulse: boolean;
  onAnimatePulseChange: (v: boolean) => void;
  routeCount: number;
  onToggleRoutes: () => void;
  routesOpen: boolean;
}) {
  return (
    <div
      data-testid="flow-legend-bar"
      className="flex flex-col justify-between gap-2.5 rounded-lg border border-[var(--border)] bg-[var(--card)] p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-[var(--text-primary)]">Legend &amp; Filters</span>
        <Button
          size="sm"
          variant={routesOpen ? "default" : "outline"}
          onClick={onToggleRoutes}
          className="h-6 px-2 text-[11px]"
          data-testid="toggle-kernel-routes-btn"
        >
          <Route className="h-3 w-3" />
          Routes ({routeCount})
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px] text-[var(--text-secondary)]">
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-5 rounded bg-[var(--topology-uplink)]" />
          <span>Wi-Fi / Uplink</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-5 rounded bg-[var(--topology-vpn)]" />
          <span>VPN Traffic</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-5 rounded bg-[var(--topology-bridge)]" />
          <span>Docker Bridge</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-5 border-b border-dashed border-[var(--crit)]" />
          <span>Down Interface</span>
        </div>
        <div className="flex items-center gap-1.5">
          <StatusBadge level="ok" label="UP" />
          <span>Active</span>
        </div>
        <div className="flex items-center gap-1.5">
          <StatusBadge level="critical" label="DOWN" />
          <span>Inactive</span>
        </div>
        <div className="col-span-2 flex items-center gap-1.5">
          <span className="inline-flex items-center gap-1 rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--accent)]">
            <Wifi className="h-2.5 w-2.5" />
            WIFI
          </span>
          <span>Wireless Adapter</span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--text-secondary)]">
        <label className="flex items-center gap-1.5">
          <Switch checked={showDownBridges} onCheckedChange={onShowDownBridgesChange} />
          <span>Show DOWN</span>
        </label>
        <label className="flex items-center gap-1.5">
          <Switch checked={hideVeth} onCheckedChange={onHideVethChange} />
          <span>Hide veth*</span>
        </label>
        <label className="flex items-center gap-1.5">
          <Switch checked={animatePulse} onCheckedChange={onAnimatePulseChange} />
          <span>Pulse</span>
        </label>
      </div>
    </div>
  );
}
