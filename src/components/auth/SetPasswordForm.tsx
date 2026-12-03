import { useState, type FormEvent } from "react";
import { AlertTriangle, Eye, EyeOff, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { AuthCardShell } from "./AuthCardShell";
import { PasswordStrength } from "./PasswordStrength";
import { useAuthStore } from "@/store/useAuthStore";

export function SetPasswordForm() {
  const setInitialPassword = useAuthStore((s) => s.setInitialPassword);
  const busy = useAuthStore((s) => s.busy);
  const storeError = useAuthStore((s) => s.error);

  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [show, setShow] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    if (password.length < 12) {
      setLocalError("Password must be at least 12 characters.");
      return;
    }
    if (password !== confirm) {
      setLocalError("Passwords do not match.");
      return;
    }
    try {
      await setInitialPassword(password);
      setPassword("");
      setConfirm("");
    } catch {
      // handled via storeError
    }
  };

  const errMsg = localError ?? storeError;

  return (
    <AuthCardShell
      subtitle="Linux observability and security console · Set local app password"
      footer="Note: This local password locks the Skopra console UI and IPC session only. It does not encrypt your Linux user account or kernel."
    >
      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3" data-testid="set-password-form">
        <div className="space-y-1">
          <label htmlFor="skopra-init-pw" className="text-xs font-medium text-[var(--text-secondary)]">
            New Password
          </label>
          <div className="relative">
            <Input
              id="skopra-init-pw"
              type={show ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 12 characters"
              autoComplete="new-password"
              autoFocus
            />
            <button
              type="button"
              onClick={() => setShow((v) => !v)}
              aria-label="Toggle password visibility"
              className="absolute right-2.5 top-2 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <PasswordStrength password={password} />

        <div className="space-y-1">
          <label htmlFor="skopra-init-pw2" className="text-xs font-medium text-[var(--text-secondary)]">
            Confirm Password
          </label>
          <Input
            id="skopra-init-pw2"
            type={show ? "text" : "password"}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            placeholder="Re-enter password"
            autoComplete="new-password"
          />
        </div>

        {errMsg && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-[var(--crit-border)] bg-[var(--crit-soft)] px-3 py-2 text-xs text-[var(--crit)]"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{errMsg}</span>
          </div>
        )}

        <Button
          type="submit"
          variant="signal"
          size="lg"
          className="w-full"
          disabled={busy || password.length < 12}
        >
          <ShieldCheck className="h-4 w-4" />
          <span>{busy ? "Securing..." : "Set Password & Unlock"}</span>
        </Button>
      </form>
    </AuthCardShell>
  );
}
