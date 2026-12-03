import { Play, Square, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { VpnSessionState } from "@/types/telemetry";
import { VPN_STATE_META } from "./vpnStateMeta";

interface VpnActionButtonProps {
  profileName: string;
  state: VpnSessionState;
  enabled: boolean;
  busy: boolean;
  onConnect: (name: string) => void;
  onDisconnect: (name: string) => void;
  onCancel: (name: string) => void;
}

export function VpnActionButton({
  profileName,
  state,
  enabled,
  busy,
  onConnect,
  onDisconnect,
  onCancel,
}: VpnActionButtonProps) {
  const meta = VPN_STATE_META[state];

  if (!enabled) {
    return (
      <Button
        size="sm"
        variant="outline"
        disabled
        title="Enable VPN Manager in Settings -> Features to manage connections"
      >
        {meta.actionLabel}
      </Button>
    );
  }

  if (meta.actionKind === "cancel") {
    return (
      <Button
        size="sm"
        variant="outline"
        disabled={busy}
        onClick={() => onCancel(profileName)}
        data-testid={`vpn-cancel-${profileName}`}
      >
        <XCircle className="h-3.5 w-3.5 text-[var(--warn)]" />
        {meta.actionLabel}
      </Button>
    );
  }

  if (meta.actionKind === "disconnect") {
    return (
      <Button
        size="sm"
        variant="outline"
        disabled={busy}
        onClick={() => onDisconnect(profileName)}
        data-testid={`vpn-disconnect-${profileName}`}
      >
        <Square className="h-3 w-3 text-[var(--crit)]" />
        {meta.actionLabel}
      </Button>
    );
  }

  return (
    <Button
      size="sm"
      variant="signal"
      disabled={busy}
      onClick={() => onConnect(profileName)}
      data-testid={`vpn-connect-${profileName}`}
    >
      <Play className="h-3 w-3" />
      {meta.actionLabel}
    </Button>
  );
}
