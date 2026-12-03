import { useState } from "react";
import { KeyRound, Lock } from "lucide-react";
import { PasswordStrength } from "@/components/auth/PasswordStrength";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAuthStore } from "@/store/useAuthStore";

export function AuthSettings() {
  const required = useAuthStore((s) => s.required);
  const idleLockMinutes = useAuthStore((s) => s.idleLockMinutes);
  const busy = useAuthStore((s) => s.busy);
  const changePassword = useAuthStore((s) => s.changePassword);
  const setIdleLock = useAuthStore((s) => s.setIdleLock);
  const setAuthRequired = useAuthStore((s) => s.setAuthRequired);

  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [disablePw, setDisablePw] = useState("");
  const [pendingIdleMins, setPendingIdleMins] = useState<number | null>(null);
  const [pendingRequired, setPendingRequired] = useState<boolean | null>(null);
  const [confirmPwOpen, setConfirmPwOpen] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const submitChangePw = async () => {
    setFeedback(null);
    if (newPw !== confirmPw) {
      setFeedback("New passwords do not match.");
      return;
    }
    try {
      await changePassword(currentPw, newPw, true);
      setCurrentPw("");
      setNewPw("");
      setConfirmPw("");
      setFeedback("Local Strix unlock password updated.");
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <Card data-testid="auth-settings-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-3.5 w-3.5 text-[var(--accent)]" />
          Local Password &amp; App Lock Policy
        </CardTitle>
        <StatusBadge
          level={required ? "ok" : "warning"}
          label={required ? "App Lock Required" : "Auto-Unlock Enabled"}
        />
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {feedback && (
          <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
            {feedback}
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <div>
              <div className="font-medium text-[var(--text-primary)]">Require Login Password</div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                App lock over local UI &amp; IPC (not OS-level security)
              </div>
            </div>
            <Switch
              checked={required}
              onCheckedChange={(checked) => setPendingRequired(checked)}
            />
          </div>

          <div className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
            <span className="font-medium text-[var(--text-primary)]">Idle Auto-Lock</span>
            <Select
              value={String(idleLockMinutes)}
              onValueChange={(v) => setPendingIdleMins(Number(v))}
            >
              <SelectTrigger className="h-7 w-32 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="5">5 minutes</SelectItem>
                <SelectItem value="10">10 minutes</SelectItem>
                <SelectItem value="15">15 minutes</SelectItem>
                <SelectItem value="30">30 minutes</SelectItem>
                <SelectItem value="60">60 minutes</SelectItem>
                <SelectItem value="0">Never</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3 space-y-3">
          <div className="font-medium text-[var(--text-primary)]">Change Local Password</div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <Input
              type="password"
              value={currentPw}
              onChange={(e) => setCurrentPw(e.target.value)}
              placeholder="Current password"
              autoComplete="current-password"
            />
            <Input
              type="password"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              placeholder="New password (12+ chars)"
              autoComplete="new-password"
            />
            <Input
              type="password"
              value={confirmPw}
              onChange={(e) => setConfirmPw(e.target.value)}
              placeholder="Confirm new password"
              autoComplete="new-password"
            />
          </div>
          {newPw.length > 0 && <PasswordStrength password={newPw} />}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-[var(--text-secondary)]">
              Recovery: <code>packaging/reset-auth.sh</code> removes <code>auth.toml</code>.
            </span>
            <Button
              size="sm"
              disabled={busy || !currentPw || newPw.length < 12}
              onClick={() => setConfirmPwOpen(true)}
            >
              <Lock className="h-3.5 w-3.5" />
              Update Password
            </Button>
          </div>
        </div>
      </CardContent>

      <ConfirmDialog
        open={pendingIdleMins != null}
        onOpenChange={(open) => !open && setPendingIdleMins(null)}
        title="Confirm Idle Auto-Lock Timeout"
        description={`Update automatic app lock inactivity timeout to ${
          pendingIdleMins === 0 ? "Never" : `${pendingIdleMins} minutes`
        }?`}
        confirmLabel="Update Timeout"
        onConfirm={() => {
          if (pendingIdleMins != null) {
            void setIdleLock(pendingIdleMins, true)
              .then(() => setFeedback("Updated idle auto-lock timeout."))
              .catch((e) => setFeedback(e instanceof Error ? e.message : String(e)));
          }
        }}
      />

      <ConfirmDialog
        open={confirmPwOpen}
        onOpenChange={setConfirmPwOpen}
        title="Confirm Password Change"
        description="Re-hash and replace ~/.config/ubuntu-sentinel/auth.toml with your new Argon2id verifier?"
        confirmLabel="Change Password"
        onConfirm={() => void submitChangePw()}
      />

      <ConfirmDialog
        open={pendingRequired === true}
        onOpenChange={(open) => {
          if (!open) setPendingRequired(null);
        }}
        title="Require Local Login?"
        description="Locks Strix automatically on launch and sleep resume."
        confirmLabel="Require Login"
        onConfirm={() => {
          setPendingRequired(null);
          void setAuthRequired(true, null, true)
            .then(() => setFeedback("Local login gate enabled."))
            .catch((e) => setFeedback(e instanceof Error ? e.message : String(e)));
        }}
      />

      <Dialog
        open={pendingRequired === false}
        onOpenChange={(open) => {
          if (!open) {
            setPendingRequired(null);
            setDisablePw("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Disable Local Login Gate?</DialogTitle>
            <DialogDescription>
              Allows Strix to open unlocked without prompting for your password. Enter your current password to confirm.
            </DialogDescription>
          </DialogHeader>
          <Input
            type="password"
            value={disablePw}
            onChange={(e) => setDisablePw(e.target.value)}
            placeholder="Current password required"
            autoComplete="current-password"
          />
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setPendingRequired(null);
                setDisablePw("");
              }}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={!disablePw}
              onClick={() => {
                const pw = disablePw;
                setPendingRequired(null);
                setDisablePw("");
                void setAuthRequired(false, pw, true)
                  .then(() => setFeedback("Local login gate disabled."))
                  .catch((e) => setFeedback(e instanceof Error ? e.message : String(e)));
              }}
            >
              Disable Login
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
