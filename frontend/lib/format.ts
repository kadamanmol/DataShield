const PLATFORMS: Record<string, string> = { macos: "macOS", windows: "Windows", linux: "Linux" };

export function platformLabel(platform: string): string {
  return PLATFORMS[platform] ?? platform;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** "just now", "5 minutes ago", "in 59 minutes", "3 days ago". */
export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const diffSec = Math.round((t - now) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 45) return "just now";
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["day", 86_400],
    ["hour", 3_600],
    ["minute", 60],
  ];
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "always" });
  for (const [unit, seconds] of units) {
    if (abs >= seconds || unit === "minute") {
      return rtf.format(Math.round(diffSec / seconds), unit);
    }
  }
  return "just now";
}
