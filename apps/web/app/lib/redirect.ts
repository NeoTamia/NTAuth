/** Same-origin relative path only: `/x`, never `//host`, `/\host` or an absolute URL. */
export function safeRedirect(value: unknown, fallback = "/account"): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) {
    return fallback;
  }
  // eslint-disable-next-line no-control-regex -- control characters let some browsers rewrite the target.
  if (/[\u0000-\u001f\u007f]/.test(value)) return fallback;
  return value;
}

/** True when the page URL carries a Better Auth signed authorization request (P7 step 2). */
export function hasSignedOAuthQuery(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.has("sig") && params.has("client_id");
}
