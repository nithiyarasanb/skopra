import { useState, type FormEvent } from "react";
import { AlertTriangle, Eye, EyeOff, Lock, Unlock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { AuthCardShell } from "./AuthCardShell";
import { useAuthStore } from "@/store/useAuthStore";

function formatCountdownClock(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function LoginForm({ subtitle = "Locked. Enter your password to continue." }: { subtitle?: string }) {
  const login = useAuthStore((s) => s.login);
  const busy = useAuthStore((s) => s.busy);
  const error = useAuthStore((s) => s.error);
  const retryAfterSecs = useAuthStore((s) => s.retryAfterSecs);

  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || retryAfterSecs > 0) return;
    try {
      await login(password);
      setPassword("");
    } catch {
      // handled in store
    }
  };

  return (
    <AuthCardShell
      subtitle={subtitle}
      footer={
        <>
          <div>Monitoring and alerts keep running while locked.</div>
          <div className="mt-1">
            Forgot password? Run{" "}
            <code className="font-mono text-[10px] text-[var(--text-secondary)]">
              packaging/reset-auth.sh
            </code>
          </div>
        </>
      }
    >
      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4" data-testid="login-form">
        <div className="space-y-1.5">
          <label
            htmlFor="skopra-login-pw"
            className="block text-[11px] font-semibold uppercase tracking-[0.12em] text-[var(--text-secondary)]"
          >
            Password
          </label>
          <div className="relative">
            <Input
              id="skopra-login-pw"
              type={show ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter local unlock password"
              autoComplete="current-password"
              autoFocus
              className="h-9 pr-9"
            />
            <button
              type="button"
              onClick={() => setShow((v) => !v)}
              aria-label="Toggle password visibility"
              className="absolute right-2.5 top-2.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {(error || retryAfterSecs > 0) && (
          <div
            role="alert"
            data-testid="auth-backoff-banner"
            className="flex items-start gap-2 rounded-md border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2 text-xs text-[var(--warn)]"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              {retryAfterSecs > 0
                ? `Too many failed attempts. Next try in ${formatCountdownClock(retryAfterSecs)} (${retryAfterSecs}s).`
                : error}
            </span>
          </div>
        )}

        <Button
          type="submit"
          variant="signal"
          size="lg"
          className="w-full"
          disabled={busy || retryAfterSecs > 0 || password.length === 0}
        >
          {retryAfterSecs > 0 ? (
            <>
              <Lock className="h-4 w-4" />
              <span>Retry in {formatCountdownClock(retryAfterSecs)}</span>
            </>
          ) : (
            <>
              <Unlock className="h-4 w-4" />
              <span>{busy ? "Verifying..." : "Unlock"}</span>
            </>
          )}
        </Button>
      </form>
    </AuthCardShell>
  );
}
