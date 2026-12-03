import type { ReactNode } from "react";
import { StatusBadge, type BadgeLevel } from "@/components/shared/StatusBadge";
import { cn } from "@/lib/utils";

export type FlowNodeTone = "uplink" | "vpn" | "openvpn3" | "ok" | "bridge" | "down" | "neutral";

const TONE_BORDER_CLASSES: Record<FlowNodeTone, string> = {
  uplink: "border-[var(--accent)] bg-[var(--card)]",
  vpn: "border-[var(--ok-border)] bg-[var(--card)]",
  openvpn3: "border-[var(--ovpn3-border)] bg-[var(--ovpn3-soft)]",
  ok: "border-[var(--ok-border)] bg-[var(--card)]",
  bridge: "border-[var(--topology-bridge-border)] bg-[var(--card)]",
  down: "border-dashed border-[var(--crit-border)] bg-[var(--bg)] opacity-85",
  neutral: "border-[var(--border)] bg-[var(--card)]",
};

interface FlowNodeCardProps {
  nodeId: string;
  title: string;
  subtitle?: string | null;
  icon?: ReactNode;
  tone?: FlowNodeTone;
  statusBadge?: { level: BadgeLevel; label: string };
  extraBadge?: { level: BadgeLevel; label: string };
  metrics?: string | null;
  secondaryLine?: string | null;
  selected?: boolean;
  onClick?: () => void;
  className?: string;
  children?: ReactNode;
}

export function FlowNodeCard({
  nodeId,
  title,
  subtitle,
  icon,
  tone = "neutral",
  statusBadge,
  extraBadge,
  metrics,
  secondaryLine,
  selected = false,
  onClick,
  className,
  children,
}: FlowNodeCardProps) {
  const Tag = onClick ? "button" : "div";

  return (
    <Tag
      data-flow-node-id={nodeId}
      data-testid={`flow-node-${nodeId}`}
      {...(onClick ? { type: "button" as const, onClick } : {})}
      className={cn(
        "w-full rounded-lg border p-2.5 text-left text-xs transition-colors",
        TONE_BORDER_CLASSES[tone],
        onClick && "cursor-pointer hover:border-[var(--accent)] hover:bg-[var(--card-hover)]",
        selected && "ring-2 ring-[var(--focus-ring)] border-[var(--accent)]",
        className
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-1.5 min-w-0">
          {icon && <span className="shrink-0">{icon}</span>}
          <span className="font-mono font-semibold text-[var(--text-primary)] leading-tight break-words">
            {title}
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {extraBadge && <StatusBadge level={extraBadge.level} label={extraBadge.label} />}
          {statusBadge && <StatusBadge level={statusBadge.level} label={statusBadge.label} />}
        </div>
      </div>

      {subtitle && (
        <div className="mt-1 font-mono text-[11px] text-[var(--text-secondary)] truncate">
          {subtitle}
        </div>
      )}

      {metrics && (
        <div className="mt-1 font-mono text-[11px] text-[var(--text-primary)] tabular-nums truncate">
          {metrics}
        </div>
      )}

      {secondaryLine && (
        <div className="mt-0.5 text-[10px] text-[var(--text-muted)] truncate">{secondaryLine}</div>
      )}

      {children}
    </Tag>
  );
}
