import { useEffect, type ReactNode } from "react";
import { SkopraLogo } from "@/components/shared/SkopraLogo";
import { useAuthStore } from "@/store/useAuthStore";
import { LoginForm } from "./LoginForm";
import { SetPasswordForm } from "./SetPasswordForm";

export function AuthGate({ children }: { children: ReactNode }) {
  const status = useAuthStore((s) => s.status);
  const required = useAuthStore((s) => s.required);
  const idleLockMinutes = useAuthStore((s) => s.idleLockMinutes);
  const loading = useAuthStore((s) => s.loading);
  const lock = useAuthStore((s) => s.lock);

  useEffect(() => {
    if (status !== "unlocked" || !required || idleLockMinutes <= 0) return;

    const timeoutMs = idleLockMinutes * 60_000;
    let timer = window.setTimeout(() => {
      void lock();
    }, timeoutMs);

    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        void lock();
      }, timeoutMs);
    };

    const events: Array<keyof WindowEventMap> = ["mousemove", "keydown", "mousedown", "wheel"];
    for (const ev of events) {
      window.addEventListener(ev, reset, { passive: true });
    }
    return () => {
      window.clearTimeout(timer);
      for (const ev of events) {
        window.removeEventListener(ev, reset);
      }
    };
  }, [status, required, idleLockMinutes, lock]);

  if (loading) {
    return (
      <div className="flex h-screen w-screen flex-col items-center justify-center gap-3 bg-[var(--bg)] text-[var(--text-primary)]">
        <SkopraLogo size={48} tone="signal" />
        <p className="text-xs text-[var(--text-secondary)]">Checking local session...</p>
      </div>
    );
  }

  if (status === "unset") {
    return <SetPasswordForm />;
  }

  if (status === "locked") {
    return <LoginForm />;
  }

  return <>{children}</>;
}
