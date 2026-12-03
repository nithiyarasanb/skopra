import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/shared/StatusBadge";
import type { OpenVpn3ProfileInfo, VpnSessionInfo } from "@/types/telemetry";
import { VpnActionButton } from "./VpnActionButton";
import { VpnAuthStep } from "./VpnAuthStep";
import { VpnSessionStats } from "./VpnSessionStats";
import { normalizeVpnState, VPN_STATE_META } from "./vpnStateMeta";

interface VpnProfileCardProps {
  profile: OpenVpn3ProfileInfo;
  session?: VpnSessionInfo;
  vpnManagerEnabled: boolean;
  isOrangeTheme: boolean;
  busy: boolean;
  inlineOAuthUrl?: string | null;
  onConnect: (name: string) => void;
  onDisconnect: (name: string) => void;
  onCancel: (name: string) => void;
  onRemove: (name: string) => void;
  onFetchOAuthUrl: (name: string) => Promise<string | null>;
  onOpenBrowser: (url: string) => Promise<void>;
  onFeedback: (msg: string) => void;
}

export function VpnProfileCard({
  profile,
  session,
  vpnManagerEnabled,
  isOrangeTheme,
  busy,
  inlineOAuthUrl,
  onConnect,
  onDisconnect,
  onCancel,
  onRemove,
  onFetchOAuthUrl,
  onOpenBrowser,
  onFeedback,
}: VpnProfileCardProps) {
  const effectiveState = session?.state ?? normalizeVpnState(profile.activeState);
  const meta = VPN_STATE_META[effectiveState];
  const isUserManaged = profile.managedBy === "user-dbus";
  const isConnected = effectiveState === "connected";
  const ovpn3TitleColor = isOrangeTheme ? "text-[var(--accent)]" : "text-[var(--ovpn3-text)]";

  return (
    <div
      data-testid={`vpn-profile-card-${profile.name}`}
      className={`rounded-md border p-3 text-xs transition-colors ${
        isConnected
          ? isOrangeTheme
            ? "border-[var(--accent)] bg-[var(--accent-soft)]"
            : "border-[var(--ovpn3-border)] bg-[var(--ovpn3-soft)]"
          : "border-[var(--border)] bg-[var(--card)]"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={`font-semibold truncate ${ovpn3TitleColor}`}>{profile.name}</span>
            <StatusBadge level="orange" label={profile.managedBy} />
            <StatusBadge level={meta.badge} label={meta.label} />
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--text-secondary)] truncate">
            {session?.message || profile.serviceUnit || profile.details}
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {isUserManaged && (
            <VpnActionButton
              profileName={profile.name}
              state={effectiveState}
              enabled={vpnManagerEnabled}
              busy={busy}
              onConnect={onConnect}
              onDisconnect={onDisconnect}
              onCancel={onCancel}
            />
          )}
          {isUserManaged && !isConnected && vpnManagerEnabled && (
            <Button
              size="sm"
              variant="ghost"
              disabled={busy}
              onClick={() => onRemove(profile.name)}
              title="Remove imported profile"
            >
              <Trash2 className="h-3.5 w-3.5 text-[var(--crit)]" />
            </Button>
          )}
        </div>
      </div>

      {session && isConnected && <VpnSessionStats session={session} />}

      {(effectiveState === "awaiting-auth" || session?.oauthPending) && vpnManagerEnabled && (
        <VpnAuthStep
          profileName={profile.name}
          message={session?.message || "Authenticate OpenVPN3 session in your browser."}
          inlineUrl={inlineOAuthUrl}
          timeoutRemainingSecs={session?.timeoutRemainingSecs}
          onFetchUrl={onFetchOAuthUrl}
          onOpenBrowser={onOpenBrowser}
          onFeedback={onFeedback}
        />
      )}
    </div>
  );
}
