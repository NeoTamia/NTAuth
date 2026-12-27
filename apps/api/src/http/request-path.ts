// One spelling of the request path for every hook (V2-01). Elysia routes on the raw path of
// `request.url`, so the CSRF guard, the rate limiter, the Better Auth whitelist and the metrics read
// exactly that string. Bun already resolves `.`, `..` and their percent-encoded forms and turns `\`
// into `/` before the request reaches the API; the router (with `strictPath`) is case-sensitive and
// does not decode the path. What is left are spellings that a proxy or a framework could map onto
// another route: those are refused before any hook, so a rule can never miss a path that a handler
// answers.

/** Raw path of the request URL, as Elysia's router reads it (no query, no decoding). */
export function requestPath(request: Request): string {
  const url = request.url;
  const start = url.indexOf("/", url.indexOf("//") + 2);
  if (start === -1) return "/";
  const query = url.indexOf("?", start);
  return query === -1 ? url.slice(start) : url.slice(start, query);
}

// Empty segment (`//`, trailing `/`), dot segment, `;` parameters, backslash, control characters.
// oxlint-disable-next-line eslint/no-control-regex -- control characters are what this refuses.
const NON_CANONICAL = /\/\/|\/$|(?:^|\/)\.{1,2}(?:\/|$)|[;\\\u0000-\u001f\u007f]/;
// A percent-encoded character that has a plain spelling (RFC 3986 unreserved), or a separator.
const ENCODED = /%([0-9a-f]{2})/gi;
// oxlint-disable-next-line eslint/no-control-regex -- see above.
const PLAIN_OR_SEPARATOR = /[A-Za-z0-9\-._~/\\;\u0000-\u001f\u007f]/;

/** True when the path has the one spelling routes and rules are written in. `/` is canonical. */
export function isCanonicalPath(path: string): boolean {
  if (path === "/") return true;
  if (!path.startsWith("/") || NON_CANONICAL.test(path)) return false;
  for (const [, hex] of path.matchAll(ENCODED)) {
    if (PLAIN_OR_SEPARATOR.test(String.fromCharCode(Number.parseInt(hex as string, 16)))) return false;
  }
  return true;
}
