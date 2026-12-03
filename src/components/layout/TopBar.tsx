import {
  Bell,
  BellOff,
  Lock,
  Palette,
  Pause,
  Play,
  RefreshCw,
  Server,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { findNavItem } from "@/lib/navRegistry";
import { isSmoothTheme, THEME_PRESETS, type ThemeId } from "@/lib/themes";
import { useAuthStore } from "@/store/useAuthStore";
import { useSkopraStore } from "@/store/useSkopraStore";

export function TopBar() {
  const activeSection = useSkopraStore((s) => s.activeSection);
  const system = useSkopraStore((s) => s.system);
  const paused = useSkopraStore((s) => s.paused);
  const timeRangeHours = useSkopraStore((s) => s.timeRangeHours);
  const setTimeRangeHours = useSkopraStore((s) => s.setTimeRangeHours);
  const theme = useSkopraStore((s) => s.theme);
  const setTheme = useSkopraStore((s) => s.setTheme);
  const refreshAll = useSkopraStore((s) => s.refreshAll);
  const togglePaused = useSkopraStore((s) => s.togglePaused);
  const notificationStatus = useSkopraStore((s) => s.notificationStatus);
  const muteNotifications = useSkopraStore((s) => s.muteNotifications);
  const tauriConnected = useSkopraStore((s) => s.tauriConnected);
  const lock = useAuthStore((s) => s.lock);
  const authRequired = useAuthStore((s) => s.required);

  const navMeta = findNavItem(activeSection);
  const smoothActive = isSmoothTheme(theme);
  const isMuted = Boolean(
    notificationStatus?.mutedUntil && new Date(notificationStatus.mutedUntil) > new Date()
  );

  return (
    <header className="skopra-surface relative z-10 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--bg-elevated)] px-5">
      <div className="flex items-center gap-3 min-w-0 text-xs">
        <span className="text-base font-semibold text-[var(--text-primary)] truncate">
          {navMeta.title}
        </span>
        <span className="hidden items-center gap-1.5 rounded border border-[var(--border)] bg-[var(--card)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] sm:inline-flex">
          <Server className="h-3 w-3 text-[var(--text-muted)] shrink-0" />
          <span>{system?.host.hostname ?? "localhost"}</span>
        </span>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <Select
          value={String(timeRangeHours)}
          onValueChange={(v) => setTimeRangeHours(Number(v))}
        >
          <SelectTrigger className="w-24 h-7 text-[11px] bg-[var(--card)]" aria-label="Time window">
            <SelectValue placeholder="Window" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="1">Last 1h</SelectItem>
            <SelectItem value="6">Last 6h</SelectItem>
            <SelectItem value="24">Last 24h</SelectItem>
            <SelectItem value="168">Last 7d</SelectItem>
          </SelectContent>
        </Select>

        <Button
          variant="outline"
          size="sm"
          onClick={() => void refreshAll()}
          title="Refresh telemetry now (r)"
          className="h-7 px-2.5 text-[11px]"
        >
          <RefreshCw className="h-3 w-3" />
          <span className="hidden sm:inline">Refresh</span>
        </Button>

        <div
          role="group"
          aria-label="UI Style Mode"
          className="hidden md:inline-flex items-center rounded-md border border-[var(--border)] bg-[var(--card)] p-0.5 text-[11px]"
        >
          <button
            type="button"
            data-testid="theme-style-smooth"
            onClick={() => {
              if (!smoothActive) setTheme("skopra-dark");
            }}
            className={`rounded px-2 py-0.5 font-medium transition-colors ${
              smoothActive
                ? "bg-[var(--cta)] text-[var(--on-cta)]"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            Smooth
          </button>
          <button
            type="button"
            data-testid="theme-style-classic"
            onClick={() => {
              if (smoothActive) setTheme("blue");
            }}
            className={`rounded px-2 py-0.5 font-medium transition-colors ${
              !smoothActive
                ? "bg-[var(--cta)] text-[var(--on-cta)]"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            Classic
          </button>
        </div>

        <Select value={theme} onValueChange={(v) => setTheme(v as ThemeId)}>
          <SelectTrigger
            aria-label="Theme selector"
            data-testid="topbar-theme-select"
            className="w-36 h-7 text-[11px] bg-[var(--card)]"
          >
            <span className="flex items-center gap-1.5 truncate">
              <Palette className="h-3 w-3 text-[var(--accent)] shrink-0" />
              <SelectValue placeholder="Theme" />
            </span>
          </SelectTrigger>
          <SelectContent>
            {THEME_PRESETS.map((preset) => (
              <SelectItem key={preset.id} value={preset.id}>
                {preset.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {authRequired && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => void lock()}
            title="Lock console (Ctrl+L)"
            className="h-7 px-2.5 text-[11px]"
            data-testid="topbar-lock-button"
          >
            <Lock className="h-3 w-3" />
            <span className="hidden md:inline">Lock</span>
          </Button>
        )}

        <button
          type="button"
          onClick={() => void togglePaused(!paused)}
          title={paused ? "Resume telemetry collection" : "Pause telemetry collection"}
        >
          <Badge variant={tauriConnected ? (paused ? "warning" : "ok") : "critical"}>
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                !tauriConnected
                  ? "bg-[var(--crit)]"
                  : paused
                    ? "bg-[var(--warn)]"
                    : "bg-[var(--ok)] animate-pulse"
              }`}
            />
            {!tauriConnected ? "Preview" : paused ? "Paused" : "Collecting"}
            {tauriConnected &&
              (paused ? <Play className="ml-1 h-2.5 w-2.5" /> : <Pause className="ml-1 h-2.5 w-2.5" />)}
          </Badge>
        </button>

        <Button
          variant="outline"
          size="sm"
          onClick={() => void muteNotifications(isMuted ? null : 1)}
          title={isMuted ? "Unmute desktop notifications" : "Mute desktop notifications for 1 hour"}
          className="h-7 px-2.5 text-[11px]"
        >
          {isMuted ? (
            <BellOff className="h-3 w-3 text-[var(--warn)]" />
          ) : (
            <Bell className="h-3 w-3" />
          )}
          <span className="hidden sm:inline">{isMuted ? "Muted" : "Mute"}</span>
        </Button>
      </div>
    </header>
  );
}
