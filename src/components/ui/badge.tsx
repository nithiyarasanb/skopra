import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-[var(--ui-radius-badge)] border px-2 py-0.5 text-[11px] font-medium tabular-nums transition-colors",
  {
    variants: {
      variant: {
        default: "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]",
        ok: "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]",
        warning: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]",
        critical: "border-[var(--crit-border)] bg-[var(--crit-soft)] text-[var(--crit)]",
        orange:
          "border-[var(--ovpn3)] bg-[var(--ovpn3)] text-[var(--ovpn3-solid-fg)] font-semibold",
        orangeOutlined:
          "border-[var(--accent)] bg-transparent text-[var(--accent)] font-semibold",
        muted:
          "border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
