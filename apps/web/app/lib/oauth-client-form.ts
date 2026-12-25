// Client-side checks of OAuth client fields (SEC-34 is enforced by the server; these only point at
// the faulty line before submitting).

/** Splits a textarea into trimmed non-empty lines. */
export function lines(value: string): string[] {
  return value
    .split("\n")
    .map(line => line.trim())
    .filter(Boolean);
}

/** Why a redirect or logout URI is refused, or undefined when it is acceptable. */
export function redirectUriProblem(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "Adresse absolue attendue (https://...).";
  }
  if (url.hash) return "Une adresse de retour ne peut pas contenir de fragment (#).";
  if (url.protocol === "https:") return undefined;
  if (url.protocol === "http:" && url.hostname === "localhost") return undefined;
  return "HTTPS obligatoire, sauf http://localhost pour le développement.";
}

/** Problems per line number (1-based) of a list of URIs. */
export function uriProblems(value: string): { line: number; message: string }[] {
  return lines(value)
    .map((uri, index) => ({ line: index + 1, message: redirectUriProblem(uri) }))
    .filter((entry): entry is { line: number; message: string } => Boolean(entry.message));
}
