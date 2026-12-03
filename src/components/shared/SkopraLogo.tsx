import { cn } from "@/lib/utils";

interface SkopraLogoProps {
  className?: string;
  size?: number;
  tone?: "signal" | "accent" | "mono";
  variant?: "mark" | "unboxed" | "boxed" | "wordmark";
}

/**
 * Official Skopra geometric viewfinder mark + ECG pulse line (from Skoper brand kit).
 * Uses CSS theme variables only (zero hardcoded hex).
 */
export function SkopraLogo({
  className,
  size = 32,
  tone = "signal",
  variant = "mark",
}: SkopraLogoProps) {
  const brandFill =
    tone === "mono"
      ? "var(--text-primary)"
      : tone === "accent"
        ? "var(--accent)"
        : "var(--brand, var(--cta))";

  const svg = (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 120 120"
      width={size}
      height={size}
      className={cn("shrink-0", className)}
      role="img"
      aria-label="Skopra"
    >
      {variant === "boxed" && (
        <rect
          x="2"
          y="2"
          width="116"
          height="116"
          rx="18"
          fill="var(--bg)"
          stroke="var(--border)"
          strokeWidth="4"
        />
      )}
      <rect x="6" y="6" width="36" height="72" fill={brandFill} />
      <rect x="42" y="78" width="72" height="36" fill={brandFill} />
      <circle cx="78" cy="42" r="22" fill="none" stroke={brandFill} strokeWidth="5" />
      <circle cx="78" cy="42" r="8" fill={brandFill} />
      <path
        d="M52 96 H70 L77 86 L87 108 L93 96 H104"
        fill="none"
        stroke="var(--bg-elevated)"
        strokeWidth="4.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path d="M42 6 V114 M42 78 H114" fill="none" stroke={brandFill} strokeWidth="6" />
      <rect x="6" y="6" width="108" height="108" fill="none" stroke={brandFill} strokeWidth="8" />
    </svg>
  );

  if (variant === "wordmark") {
    return (
      <div className={cn("inline-flex items-center gap-3", className)}>
        {svg}
        <div className="flex flex-col items-start">
          <span className="text-lg font-bold tracking-[0.12em] text-[var(--brand,var(--cta))] leading-none">
            SKOPRA
          </span>
          <span className="mt-1 text-[11px] font-medium tracking-wide text-[var(--text-secondary)]">
            See everything. Miss nothing.
          </span>
        </div>
      </div>
    );
  }

  return svg;
}
