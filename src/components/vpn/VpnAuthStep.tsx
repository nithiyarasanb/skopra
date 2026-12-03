import { useState } from "react";
import { Copy, ExternalLink, Clock } from "lucide-react";
import { Button } from "@/components/ui/button";

interface VpnAuthStepProps {
  profileName: string;
  message: string;
  inlineUrl?: string | null;
  timeoutRemainingSecs?: number | null;
  onFetchUrl: (name: string) => Promise<string | null>;
  onOpenBrowser: (url: string) => Promise<void>;
  onFeedback: (msg: string) => void;
}

function formatTimeoutClock(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function VpnAuthStep({
  profileName,
  message,
  inlineUrl,
  timeoutRemainingSecs,
  onFetchUrl,
  onOpenBrowser,
  onFeedback,
}: VpnAuthStepProps) {
  const [busy, setBusy] = useState(false);

  const resolveUrl = async () => {
    if (inlineUrl) return inlineUrl;
    return onFetchUrl(profileName);
  };

  const handleOpen = async () => {
    setBusy(true);
    try {
      const url = await resolveUrl();
      if (!url) {
        onFeedback("OAuth2 authorization URL expired or unavailable; retry connecting.");
        return;
      }
      await onOpenBrowser(url);
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    setBusy(true);
    try {
      const url = await resolveUrl();
      if (!url) {
        onFeedback("OAuth2 authorization URL unavailable to copy.");
        return;
      }
      await navigator.clipboard?.writeText(url);
      onFeedback("Copied OAuth2 authorization link to clipboard (not persisted on disk).");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid={`vpn-oauth-step-${profileName}`}
      className="mt-2 space-y-2 rounded border border-[var(--ovpn3-border)] bg-[var(--ovpn3-soft)] p-2.5 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-[var(--text-primary)]">{message}</span>
        {timeoutRemainingSecs != null && (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--warn)] tabular-nums">
            <Clock className="h-3 w-3" />
            Times out in {formatTimeoutClock(timeoutRemainingSecs)}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="signal" disabled={busy} onClick={() => void handleOpen()}>
          <ExternalLink className="h-3.5 w-3.5" />
          Open in browser
        </Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleCopy()}>
          <Copy className="h-3.5 w-3.5" />
          Copy link
        </Button>
      </div>
    </div>
  );
}
