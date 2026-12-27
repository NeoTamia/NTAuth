/** Keeps the browser family only: a full user agent is a fingerprint NTAuth does not need (NTAUTH-57). */
export function minimizeUserAgent(userAgent: string | null | undefined): string | null {
  if (!userAgent) return null;
  if (/\bEdg(?:e|A|iOS)?\//.test(userAgent)) return "Edge";
  if (/\bFirefox\/|\bFxiOS\//.test(userAgent)) return "Firefox";
  if (/\bChrome\/|\bCriOS\/|\bChromium\//.test(userAgent)) return "Chrome";
  if (/\bSafari\//.test(userAgent) && /\bVersion\//.test(userAgent)) return "Safari";
  return "Other";
}
