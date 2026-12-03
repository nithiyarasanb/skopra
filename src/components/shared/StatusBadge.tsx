import { AlertOctagon, AlertTriangle, CheckCircle2, Info, Shield } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { useSentinelStore } from "@/store/useSentinelStore";

export type BadgeLevel = "ok" | "warning" | "critical" | "orange" | "info" | "muted";

export function StatusBadge({
  level,
  label,
}: {
  level: BadgeLevel;
  label: string;
}) {
  const theme = useSentinelStore((s) => s.theme);

  if (level === "orange") {
    const isOrangeTheme = theme === "orange";
    return (
      <Badge
        variant={isOrangeTheme ? "orangeOutlined" : "orange"}
        data-ovpn3-badge={isOrangeTheme ? "outlined" : "solid"}
      >
        <Shield className="h-3 w-3 shrink-0" />
        <span>{label}</span>
      </Badge>
    );
  }

  const variant = level === "info" ? "default" : level;
  const icon =
    level === "critical" ? (
      <AlertOctagon className="h-3 w-3 shrink-0" aria-hidden="true" />
    ) : level === "warning" ? (
      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
    ) : level === "ok" ? (
      <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
    ) : level === "info" ? (
      <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
    ) : null;

  return (
    <Badge variant={variant}>
      {icon}
      <span>{label}</span>
    </Badge>
  );
}

export function severityToLevel(severity: string): BadgeLevel {
  const s = severity.toLowerCase();
  if (
    s === "critical" ||
    s === "emerg" ||
    s === "alert" ||
    s === "crit" ||
    s === "err" ||
    s === "error" ||
    s === "terminated"
  ) {
    return "critical";
  }
  if (s === "warning" || s === "warn" || s === "unreachable") return "warning";
  if (s === "notice" || s === "info") return "info";
  if (
    s === "healthy" ||
    s === "connected" ||
    s === "allow" ||
    s === "noerror" ||
    s === "resolved"
  ) {
    return "ok";
  }
  return "muted";
}
