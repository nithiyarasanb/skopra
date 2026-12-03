import type { ReactNode } from "react";
import { StrixLogo } from "@/components/shared/StrixLogo";
import { MatrixRainCanvas } from "@/components/layout/MatrixRainCanvas";

interface AuthCardShellProps {
  subtitle: string;
  children: ReactNode;
  footer?: ReactNode;
}

export function AuthCardShell({ subtitle, children, footer }: AuthCardShellProps) {
  return (
    <div className="sentinel-surface relative flex min-h-screen w-screen items-center justify-center bg-[var(--bg)] p-4 text-[var(--text-primary)]">
      <MatrixRainCanvas />
      <div className="relative z-10 w-full max-w-[420px] rounded-xl border border-[var(--border)] bg-[var(--card)] p-8 shadow-xl">
        <div className="mb-6 flex flex-col items-center text-center">
          <StrixLogo size={52} tone="signal" variant="unboxed" />
          <h1 className="mt-3 text-lg font-bold tracking-[0.22em] text-[var(--text-primary)]">
            STRIX
          </h1>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">{subtitle}</p>
        </div>
        {children}
        {footer && (
          <div className="mt-5 border-t border-[var(--border)] pt-4 text-center text-[11px] leading-relaxed text-[var(--text-muted)]">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
