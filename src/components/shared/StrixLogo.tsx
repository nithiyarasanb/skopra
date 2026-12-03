import { cn } from "@/lib/utils";

interface StrixLogoProps {
  className?: string;
  size?: number;
  tone?: "signal" | "accent" | "mono";
  variant?: "unboxed" | "boxed";
}

/**
 * Strix geometric mark: hexagonal sentinel shield + owl eye ring + live heartbeat pulse.
 * Uses CSS theme tokens only (no hardcoded hex).
 */
export function StrixLogo({
  className,
  size = 32,
  tone = "signal",
  variant = "unboxed",
}: StrixLogoProps) {
  const strokeToken =
    tone === "mono"
      ? "var(--text-primary)"
      : tone === "accent"
        ? "var(--accent)"
        : "var(--cta)";

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 256 256"
      width={size}
      height={size}
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      {variant === "boxed" && (
        <rect
          x="6"
          y="6"
          width="244"
          height="244"
          rx="52"
          fill="var(--bg)"
          stroke="var(--border)"
          strokeWidth="6"
        />
      )}
      <polygon
        points="128,36 208,82 208,174 128,220 48,174 48,82"
        fill="none"
        stroke={strokeToken}
        strokeWidth="20"
        strokeLinejoin="round"
      />
      <circle cx="128" cy="128" r="42" fill="none" stroke="var(--text-primary)" strokeWidth="14" />
      <polyline
        points="68,128 100,128 115,100 132,156 147,118 158,128 188,128"
        fill="none"
        stroke={strokeToken}
        strokeWidth="14"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
