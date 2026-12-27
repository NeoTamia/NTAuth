// Dates in French, in the browser's time zone (spec 5.1). Server rendering uses the same locale;
// relative labels are refreshed on the client by components/app/RelativeTime.vue.
const dateTime = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "short" });
const dateTimeSeconds = new Intl.DateTimeFormat("fr-FR", { dateStyle: "long", timeStyle: "medium" });
const dateOnly = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium" });
const relative = new Intl.RelativeTimeFormat("fr-FR", { numeric: "auto" });
const number = new Intl.NumberFormat("fr-FR");

export type DateInput = Date | string | number;

function toDate(value: DateInput): Date {
  return value instanceof Date ? value : new Date(value);
}

export function formatDateTime(value: DateInput): string {
  return dateTime.format(toDate(value));
}

export function formatExactDateTime(value: DateInput): string {
  return dateTimeSeconds.format(toDate(value));
}

export function formatDate(value: DateInput): string {
  return dateOnly.format(toDate(value));
}

export function formatNumber(value: number): string {
  return number.format(value);
}

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["week", 7 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
];

/** "il y a 5 minutes", "dans 3 jours", "à l'instant". */
export function formatRelative(value: DateInput, now: number = Date.now()): string {
  const seconds = Math.round((toDate(value).getTime() - now) / 1000);
  const absolute = Math.abs(seconds);
  if (absolute < 45) return "à l'instant";
  for (const [unit, size] of UNITS) {
    if (absolute >= size) return relative.format(Math.round(seconds / size), unit);
  }
  return relative.format(Math.round(seconds / 60), "minute");
}

/** Short user-agent summary for the session list ("Firefox sur Linux"). */
export function describeUserAgent(userAgent: string | null | undefined): string {
  if (!userAgent) return "Navigateur inconnu";
  const browser = /Edg\//.test(userAgent)
    ? "Edge"
    : /Firefox\//.test(userAgent)
      ? "Firefox"
      : /Chrome\//.test(userAgent)
        ? "Chrome"
        : /Safari\//.test(userAgent)
          ? "Safari"
          : "Navigateur";
  const os = /Android/.test(userAgent)
    ? "Android"
    : /iPhone|iPad/.test(userAgent)
      ? "iOS"
      : /Mac OS X|Macintosh/.test(userAgent)
        ? "macOS"
        : /Windows/.test(userAgent)
          ? "Windows"
          : /Linux/.test(userAgent)
            ? "Linux"
            : undefined;
  return os ? `${browser} sur ${os}` : browser;
}
