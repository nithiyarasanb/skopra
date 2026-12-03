export type ThemeId =
  | "skopra-dark"
  | "skopra-light"
  | "blue"
  | "orange"
  | "matrix"
  | "midnight-oled"
  | "high-contrast";

export interface ThemePresetMeta {
  id: ThemeId;
  name: string;
  description: string;
  styleGroup: "smooth" | "classic";
  isMandatory?: boolean;
}

export const THEME_STORAGE_KEY = "skopra:theme";
export const MATRIX_RAIN_STORAGE_KEY = "skopra:matrix-rain";

export const THEME_PRESETS: ThemePresetMeta[] = [
  {
    id: "skopra-dark",
    name: "Skopra Smooth (Dark)",
    description: "Official smooth dark observability canvas (#0B0F19 / #F97316) with pill nav & soft cards.",
    styleGroup: "smooth",
    isMandatory: true,
  },
  {
    id: "skopra-light",
    name: "Skopra Smooth (Light)",
    description: "Official smooth light workspace (#FFFFFF / #EA580C) with WCAG AA contrast.",
    styleGroup: "smooth",
    isMandatory: true,
  },
  {
    id: "blue",
    name: "Classic Blue (Old UI)",
    description: "Compact classic dark observability layout with electric blue accents.",
    styleGroup: "classic",
    isMandatory: true,
  },
  {
    id: "orange",
    name: "Classic Orange (Old UI)",
    description: "Compact classic warm obsidian amber palette with outlined OpenVPN3 badges.",
    styleGroup: "classic",
    isMandatory: true,
  },
  {
    id: "matrix",
    name: "Classic Matrix (Old UI)",
    description: "Compact classic phosphor green CRT glow with JetBrains Mono typography.",
    styleGroup: "classic",
    isMandatory: true,
  },
  {
    id: "midnight-oled",
    name: "Midnight OLED",
    description: "True-black OLED canvas with crisp cyan telemetry accents.",
    styleGroup: "smooth",
  },
  {
    id: "high-contrast",
    name: "High Contrast",
    description: "Maximum edge definition and high-luminance status contrast.",
    styleGroup: "classic",
  },
];

export function isSmoothTheme(theme: ThemeId): boolean {
  return theme === "skopra-dark" || theme === "skopra-light" || theme === "midnight-oled";
}

const ALLOWED_THEMES = new Set<ThemeId>(THEME_PRESETS.map((t) => t.id));

export function isValidThemeId(val: string | null | undefined): val is ThemeId {
  return Boolean(val && ALLOWED_THEMES.has(val as ThemeId));
}

export function getInitialTheme(): ThemeId {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.getAttribute("data-theme");
    if (isValidThemeId(attr)) return attr;
  }
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (isValidThemeId(saved)) return saved;
  } catch {
    // ignore storage errors
  }
  return "skopra-dark";
}

export function applyThemeToDocument(theme: ThemeId): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", theme);
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // ignore storage errors
  }
}

export function getInitialMatrixRain(): boolean {
  try {
    return localStorage.getItem(MATRIX_RAIN_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function saveMatrixRainPreference(enabled: boolean): void {
  try {
    localStorage.setItem(MATRIX_RAIN_STORAGE_KEY, enabled ? "true" : "false");
  } catch {
    // ignore storage errors
  }
}

export interface ComputedChartPalette {
  card: string;
  border: string;
  panelBg: string;
  panelBorder: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  brand: string;
  accent: string;
  accentSoft: string;
  cta: string;
  ok: string;
  warn: string;
  crit: string;
  info: string;
  series: string[];
  thresholdOk: string;
  thresholdWarn: string;
  thresholdCrit: string;
}

export function readComputedChartPalette(): ComputedChartPalette {
  if (typeof window === "undefined") {
    return {
      card: "Canvas",
      border: "GrayText",
      panelBg: "Canvas",
      panelBorder: "GrayText",
      textPrimary: "CanvasText",
      textSecondary: "GrayText",
      textMuted: "GrayText",
      brand: "Highlight",
      accent: "Highlight",
      accentSoft: "Highlight",
      cta: "Highlight",
      ok: "Highlight",
      warn: "Highlight",
      crit: "Highlight",
      info: "Highlight",
      series: ["Highlight", "Highlight", "Highlight", "Highlight", "Highlight", "Highlight"],
      thresholdOk: "Highlight",
      thresholdWarn: "Highlight",
      thresholdCrit: "Highlight",
    };
  }
  const styles = getComputedStyle(document.documentElement);
  const get = (name: string, fallback = "currentColor") =>
    styles.getPropertyValue(name).trim() || fallback;

  const accent = get("--accent");
  const brand = get("--brand", get("--cta", accent));
  const cta = get("--cta", accent);
  const ok = get("--ok");
  const warn = get("--warn");
  const crit = get("--crit");
  const info = get("--info");

  return {
    card: get("--card"),
    border: get("--border"),
    panelBg: get("--panel-bg", get("--card")),
    panelBorder: get("--panel-border", get("--border")),
    textPrimary: get("--text-primary"),
    textSecondary: get("--text-secondary"),
    textMuted: get("--text-muted", get("--text-secondary")),
    brand,
    accent,
    accentSoft: get("--accent-soft"),
    cta,
    ok,
    warn,
    crit,
    info,
    series: [
      get("--series-1", accent),
      get("--series-2", info),
      get("--series-3", ok),
      get("--series-4", warn),
      get("--series-5", crit),
      get("--series-6", accent),
    ],
    thresholdOk: get("--threshold-ok", ok),
    thresholdWarn: get("--threshold-warn", warn),
    thresholdCrit: get("--threshold-crit", crit),
  };
}
