export interface LogLevelStyle {
  label: string;
  badgeClass: string;
  lineTintClass: string;
}

export const LOG_LEVEL_STYLES: Record<string, LogLevelStyle> = {
  error: {
    label: "ERROR",
    badgeClass: "border-[var(--crit-border)] bg-[var(--crit-soft)] text-[var(--crit)]",
    lineTintClass: "text-[var(--crit)]",
  },
  warn: {
    label: "WARN",
    badgeClass: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]",
    lineTintClass: "text-[var(--warn)]",
  },
  info: {
    label: "INFO",
    badgeClass: "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]",
    lineTintClass: "text-[var(--text-primary)]",
  },
  debug: {
    label: "DEBUG",
    badgeClass: "border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)]",
    lineTintClass: "text-[var(--text-secondary)]",
  },
};

export function getLogLevelStyle(level: string): LogLevelStyle {
  return LOG_LEVEL_STYLES[level.toLowerCase()] ?? LOG_LEVEL_STYLES.info;
}
