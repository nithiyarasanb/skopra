export function formatMetricValue(value: number | null | undefined, unit?: string): string {
  if (value == null || Number.isNaN(value)) return "—";
  const u = (unit ?? "").trim();
  if (u === "%" || u === "percent") return `${value.toFixed(1)}%`;
  if (u === "bytes") {
    if (value >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(2)} GiB`;
    if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(1)} MiB`;
    if (value >= 1024) return `${(value / 1024).toFixed(1)} KiB`;
    return `${value.toFixed(0)} B`;
  }
  if (u === "bytes/s" || u === "B/s") {
    if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(2)} MiB/s`;
    if (value >= 1024) return `${(value / 1024).toFixed(1)} KiB/s`;
    return `${value.toFixed(0)} B/s`;
  }
  if (u === "ms") return `${value.toFixed(1)} ms`;
  if (u === "°C" || u === "celsius") return `${value.toFixed(1)} °C`;
  if (u === "state") return value >= 0.5 ? "UP (1)" : "DOWN (0)";
  return Number.isInteger(value) ? `${value}${u ? ` ${u}` : ""}` : `${value.toFixed(2)}${u ? ` ${u}` : ""}`;
}
