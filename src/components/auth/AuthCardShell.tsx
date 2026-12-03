import type { ReactNode } from "react";
import { SkopraLogo } from "@/components/shared/SkopraLogo";
import { MatrixRainCanvas } from "@/components/layout/MatrixRainCanvas";

interface AuthCardShellProps {
  subtitle: string;
  children: ReactNode;
  footer?: ReactNode;
}

export function AuthCardShell({ subtitle, children, footer }: AuthCardShellProps) {
  return (
    <div className="skopra-surface relative flex min-h-screen w-screen items-center justify-center bg-[var(--bg)] p-4 text-[var(--text-primary)]">
      <MatrixRainCanvas />
      <div className="relative z-10 w-full max-w-[420px] rounded-[var(--ui-radius-card)] border border-[var(--border)] bg-[var(--card)] p-8 shadow-xl">
        <div className="mb-6 flex flex-col items-center text-center">
          <SkopraLogo size={46} tone="signal" variant="wordmark" />
          <p className="mt-2 text-xs text-[var(--text-secondary)]">{subtitle}</p>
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
