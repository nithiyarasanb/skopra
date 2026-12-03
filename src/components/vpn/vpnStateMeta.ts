import type { BadgeLevel } from "@/components/shared/StatusBadge";
import type { VpnSessionState } from "@/types/telemetry";

export interface VpnStateUiSpec {
  label: string;
  badge: BadgeLevel;
  actionKind: "connect" | "cancel" | "disconnect";
  actionLabel: string;
}

/**
 * Authoritative declarative UI lookup table mapping VpnSessionState -> badge, label, and primary action.
 */
export const VPN_STATE_META: Record<VpnSessionState, VpnStateUiSpec> = {
  disconnected: {
    label: "Disconnected",
    badge: "muted",
    actionKind: "connect",
    actionLabel: "Connect",
  },
  connecting: {
    label: "Connecting",
    badge: "info",
    actionKind: "cancel",
    actionLabel: "Cancel",
  },
  "awaiting-auth": {
    label: "Awaiting OAuth",
    badge: "orange",
    actionKind: "cancel",
    actionLabel: "Cancel",
  },
  connected: {
    label: "Connected",
    badge: "ok",
    actionKind: "disconnect",
    actionLabel: "Disconnect",
  },
  disconnecting: {
    label: "Disconnecting",
    badge: "warning",
    actionKind: "cancel",
    actionLabel: "Cancel",
  },
  error: {
    label: "Error",
    badge: "critical",
    actionKind: "connect",
    actionLabel: "Retry Connect",
  },
};

export function normalizeVpnState(raw?: string | null): VpnSessionState {
  const clean = (raw ?? "").trim().toLowerCase();
  if (clean === "connected") return "connected";
  if (clean === "connecting") return "connecting";
  if (clean === "awaiting-auth" || clean === "oauth_url") return "awaiting-auth";
  if (clean === "disconnecting") return "disconnecting";
  if (clean === "error" || clean === "failed") return "error";
  return "disconnected";
}
