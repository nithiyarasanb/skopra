import { Check, X } from "lucide-react";

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: "Too short" | "Fair" | "Good" | "Strong";
  percent: number;
  toneClass: string;
} {
  if (password.length < 12) {
    return {
      score: 1,
      label: "Too short",
      percent: Math.max(12, Math.round((password.length / 12) * 35)),
      toneClass: "bg-[var(--crit)] text-[var(--crit)]",
    };
  }
  let score = 2;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password) || password.length >= 16) score += 1;

  if (score <= 2) {
    return { score, label: "Fair", percent: 55, toneClass: "bg-[var(--warn)] text-[var(--warn)]" };
  }
  if (score <= 4) {
    return {
      score,
      label: "Good",
      percent: 78,
      toneClass: "bg-[var(--accent)] text-[var(--accent)]",
    };
  }
  return { score, label: "Strong", percent: 100, toneClass: "bg-[var(--ok)] text-[var(--ok)]" };
}

export function PasswordStrength({ password }: { password: string }) {
  const { label, percent, toneClass } = evaluatePasswordStrength(password);
  const [barColor, textColor] = toneClass.split(" ");
  const hasMinLen = password.length >= 12;

  return (
    <div className="space-y-1.5 text-[11px]" data-testid="password-strength">
      <div className="flex items-center justify-between">
        <span className="text-[var(--text-secondary)]">Password strength</span>
        <span className={`font-semibold ${textColor}`}>{label}</span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg)] border border-[var(--border)]">
        <div
          className={`h-full transition-all duration-200 ${barColor}`}
          style={{ width: `${percent}%` }}
        />
      </div>
      <div className="flex items-center gap-1.5 text-[var(--text-secondary)]">
        {hasMinLen ? (
          <Check className="h-3 w-3 text-[var(--ok)] shrink-0" />
        ) : (
          <X className="h-3 w-3 text-[var(--crit)] shrink-0" />
        )}
        <span>At least 12 characters required (Argon2id local verifier)</span>
      </div>
    </div>
  );
}
