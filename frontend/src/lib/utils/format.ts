export type TimeRangeValue = "24h" | "7d" | "30d" | "all";

export const TIME_RANGE_OPTIONS: Array<{ value: TimeRangeValue; label: string }> = [
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "all", label: "All recorded" },
];

const TIMESTAMP_FORMATTER = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

const SHORT_DATE_FORMATTER = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "2-digit",
  year: "numeric",
});

export function getTimeRangeCutoffMs(range: TimeRangeValue): number | null {
  if (range === "all") return null;
  const hours = range === "24h" ? 24 : range === "7d" ? 24 * 7 : 24 * 30;
  return Date.now() - hours * 3600 * 1000;
}

export function getTimeRangeCutoff(range: TimeRangeValue): Date | null {
  const cutoffMs = getTimeRangeCutoffMs(range);
  return cutoffMs === null ? null : new Date(cutoffMs);
}

export function isWithinTimeRange(
  isoTimestamp: string | null | undefined,
  range: TimeRangeValue
): boolean {
  if (range === "all") return true;
  if (!isoTimestamp) return false;
  const parsedMs = Date.parse(isoTimestamp);
  if (Number.isNaN(parsedMs)) return false;
  const cutoffMs = getTimeRangeCutoffMs(range);
  if (cutoffMs === null) return true;
  return parsedMs >= cutoffMs;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 19);
  return TIMESTAMP_FORMATTER.format(d);
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return SHORT_DATE_FORMATTER.format(d);
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const diffSec = Math.round((Date.now() - d.getTime()) / 1000);
  if (diffSec < 0) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) {
    return "—";
  }
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  if (mins < 60) return `${mins}m ${rem}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function formatConfidence(conf: number | null | undefined): string {
  if (conf === null || conf === undefined || Number.isNaN(conf)) return "—";
  return `${Math.round(conf * 100)}%`;
}

export function formatCategoryLabel(key: string | null | undefined): string {
  if (!key) return "Unknown";
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export const CATEGORY_COLORS: Record<string, string> = {
  reconnaissance: "#38bdf8",
  enumeration: "#22d3ee",
  credential_access: "#f59e0b",
  privilege_escalation: "#ef4444",
  payload_delivery: "#fb923c",
  execution: "#f43f5e",
  persistence: "#a855f7",
  defense_evasion: "#eab308",
  lateral_movement: "#6366f1",
  exfiltration: "#dc2626",
  prompt_injection: "#ec4899",
  unknown: "#64748b",
};

export function getCategoryColor(category: string | null | undefined): string {
  if (!category) return CATEGORY_COLORS.unknown;
  return CATEGORY_COLORS[category.toLowerCase()] ?? "#38bdf8";
}

export function inferCategorySeverity(
  category: string | null | undefined,
  isInjection?: boolean
): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" {
  if (isInjection) return "CRITICAL";
  const c = (category || "").toLowerCase();
  if (
    c === "privilege_escalation" ||
    c === "exfiltration" ||
    c === "prompt_injection"
  ) {
    return "CRITICAL";
  }
  if (
    c === "credential_access" ||
    c === "payload_delivery" ||
    c === "execution" ||
    c === "persistence" ||
    c === "defense_evasion" ||
    c === "lateral_movement"
  ) {
    return "HIGH";
  }
  if (c === "reconnaissance" || c === "enumeration") {
    return "MEDIUM";
  }
  return "LOW";
}
