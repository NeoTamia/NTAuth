// Client-side checks of OAuth client fields (SEC-34 is enforced by the server; these only point at
// the faulty line before submitting).

/** Splits a textarea into trimmed non-empty lines. */
export function lines(value: string): string[] {
  return value
    .split("\n")
    .map(line => line.trim())
    .filter(Boolean);
}

/** The only hosts where plain http is accepted (SEC-34, RFC 8252), any port. */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Why a redirect or logout URI is refused, or undefined when it is acceptable. */
export function redirectUriProblem(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "Adresse absolue attendue (https://...).";
  }
  if (value.includes("#")) return "Une adresse de retour ne peut pas contenir de fragment (#).";
  if (url.username || url.password) return "Une adresse de retour ne peut pas contenir d'identifiants.";
  if (url.protocol === "https:") return undefined;
  if (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname)) return undefined;
  return "HTTPS obligatoire, sauf sur localhost, 127.0.0.1 ou [::1] (boucle locale).";
}

/** Problems per line number (1-based) of a list of URIs. */
export function uriProblems(value: string): { line: number; message: string }[] {
  return lines(value)
    .map((uri, index) => ({ line: index + 1, message: redirectUriProblem(uri) }))
    .filter((entry): entry is { line: number; message: string } => Boolean(entry.message));
}
