import type { ReactNode } from "react";
import { AlertOctagon, AlertTriangle } from "lucide-react";
import { cn } from "@/lib/utils";
import { StatusBadge } from "@/components/shared/StatusBadge";

interface MetricCardProps {
  title: string;
  value: string;
  subtitle?: string;
  status?: "ok" | "warning" | "critical" | "orange" | "neutral";
  icon?: ReactNode;
  rightBadge?: ReactNode;
  progressPct?: number;
  className?: string;
}

export function MetricCard({
  title,
  value,
  subtitle,
  status = "neutral",
  icon,
  rightBadge,
  progressPct,
  className,
}: MetricCardProps) {
  const accentBorder =
    status === "critical"
      ? "border-[var(--crit-border)]"
      : status === "warning"
        ? "border-[var(--warn-border)]"
        : status === "orange"
          ? "border-[var(--ovpn3-border)]"
          : status === "ok"
            ? "border-[var(--ok-border)]"
            : "border-[var(--border)]";

  const barColor =
    status === "critical"
      ? "bg-[var(--crit)]"
      : status === "warning"
        ? "bg-[var(--warn)]"
        : status === "orange"
          ? "bg-[var(--ovpn3)]"
          : status === "ok"
            ? "bg-[var(--ok)]"
            : "bg-[var(--accent)]";

  const autoBadge =
    rightBadge ??
    (status === "critical" ? (
      <StatusBadge level="critical" label="CRIT" />
    ) : status === "warning" ? (
      <StatusBadge level="warning" label="WARN" />
    ) : null);

  return (
    <div
      className={cn(
        "sentinel-card rounded-lg border bg-[var(--card)] p-3.5 hover:border-[var(--border-strong)]",
        accentBorder,
        className
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)]">
          {status === "critical" && !icon ? (
            <AlertOctagon className="h-3.5 w-3.5 text-[var(--crit)]" />
          ) : status === "warning" && !icon ? (
            <AlertTriangle className="h-3.5 w-3.5 text-[var(--warn)]" />
          ) : (
            icon
          )}
          {title}
        </span>
        {autoBadge}
      </div>
      <div className="mt-2 flex items-baseline justify-between gap-2">
        <span className="font-mono text-xl font-semibold tracking-tight text-[var(--text-primary)] tabular-nums">
          {value}
        </span>
        {subtitle && (
          <span className="truncate text-[11px] text-[var(--text-secondary)] tabular-nums">
            {subtitle}
          </span>
        )}
      </div>
      {typeof progressPct === "number" && (
        <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg)]">
          <div
            className={cn("h-full rounded-full transition-all duration-300", barColor)}
            style={{ width: `${Math.max(0, Math.min(100, progressPct))}%` }}
          />
        </div>
      )}
    </div>
  );
}
