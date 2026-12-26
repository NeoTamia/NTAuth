// Redirect URI policy (SEC-34, RFC 8252 7.3 and 8.3): https everywhere, plain http only on the exact
// loopback hosts `localhost`, `127.0.0.1` and `[::1]`, on any port. URIs are stored in normalized
// form and Better Auth compares them byte for byte at authorization (web clients: no wildcard, no
// port relaxation), so the loopback exception never widens the match.

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * True for an `http:` URL on an exact loopback host, without credentials or fragment. `URL` has
 * already normalized the host, so `localhost.evil.com`, `127.0.0.1.nip.io` or `localhost@evil.com`
 * (whose host is `evil.com`) are not loopback. Also given to Better Auth as `allowInsecureRedirectUri`.
 */
export function isLoopbackHttpUrl(url: URL): boolean {
  return (
    url.protocol === "http:" &&
    LOOPBACK_HOSTS.has(url.hostname) &&
    url.username === "" &&
    url.password === "" &&
    url.hash === ""
  );
}

/** Why a redirect or post-logout URI is refused, or undefined when it can be registered. */
export function redirectUriProblem(value: string): string | undefined {
  const url = URL.parse(value);
  if (!url) return "Must be an absolute URL";
  // A trailing `#` leaves `url.hash` empty but still defines a fragment.
  if (value.includes("#")) return "Must not contain a fragment";
  if (value.includes("*")) return "Must not contain a wildcard";
  if (url.username || url.password) return "Must not contain credentials";
  if (url.protocol !== "https:" && !isLoopbackHttpUrl(url)) {
    return "Must use https (http only on localhost, 127.0.0.1 or [::1])";
  }
  if (url.href !== value) return "Must be in normalized form";
  return undefined;
}

/** Validation issues of a list of URIs, with the JSON pointer of each faulty entry. */
export function redirectUriIssues(field: string, uris: readonly string[]) {
  const issues: { path: string; code: string; message: string }[] = [];
  uris.forEach((value, index) => {
    const message = redirectUriProblem(value);
    if (message) issues.push({ path: `/${field}/${index}`, code: "redirect_uri", message });
  });
  if (new Set(uris).size !== uris.length)
    issues.push({ path: `/${field}`, code: "uniqueItems", message: "Duplicate URI" });
  return issues;
}
