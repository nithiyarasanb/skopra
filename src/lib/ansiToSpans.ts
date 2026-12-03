export interface AnsiSpan {
  text: string;
  className?: string;
}

const ANSI_TOKEN_CLASSES: Record<number, string> = {
  1: "font-semibold",
  31: "text-[var(--crit)]",
  91: "text-[var(--crit)]",
  32: "text-[var(--ok)]",
  92: "text-[var(--ok)]",
  33: "text-[var(--warn)]",
  93: "text-[var(--warn)]",
  34: "text-[var(--accent)]",
  94: "text-[var(--accent)]",
  36: "text-[var(--info)]",
  96: "text-[var(--info)]",
  90: "text-[var(--text-secondary)]",
};

const ANSI_SGR_RE = /\x1b\[([0-9;]*)m/g;

/**
 * Splits a log line with SGR escape sequences into safe React text spans mapped to CSS tokens.
 * Never evaluates HTML; strips unrecognized control bytes cleanly.
 */
export function ansiToSpans(raw: string): AnsiSpan[] {
  const spans: AnsiSpan[] = [];
  let lastIndex = 0;
  let currentClass: string | undefined;

  ANSI_SGR_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ANSI_SGR_RE.exec(raw)) !== null) {
    if (match.index > lastIndex) {
      spans.push({
        text: raw.slice(lastIndex, match.index),
        className: currentClass,
      });
    }
    const codes = match[1]
      .split(";")
      .filter((c) => c.length > 0)
      .map((c) => Number(c));

    if (codes.length === 0 || codes.includes(0)) {
      currentClass = undefined;
    } else {
      for (const code of codes) {
        if (ANSI_TOKEN_CLASSES[code]) {
          currentClass = ANSI_TOKEN_CLASSES[code];
        }
      }
    }
    lastIndex = ANSI_SGR_RE.lastIndex;
  }

  if (lastIndex < raw.length) {
    spans.push({ text: raw.slice(lastIndex), className: currentClass });
  }
  return spans.length > 0 ? spans : [{ text: raw }];
}
