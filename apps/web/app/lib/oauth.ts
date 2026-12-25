// Signed authorization request carried by /sign-in, /select-organization and /consent (P7). The page
// passes the query on byte for byte; the server verifies the signature. `exp` (seconds) is read here
// only to avoid showing a form that can no longer succeed: the server stays the authority (SEC-13).
import { hasSignedOAuthQuery } from "~/lib/redirect";

/**
 * Raw query of the page request, without the leading `?`, exactly as received. It is captured during
 * server rendering and carried in the payload: on hydration Vue Router rewrites the address bar
 * with its own query encoding, so `window.location.search` is no longer the signed bytes.
 */
export function useRawQuery(): string {
  const route = useRoute();
  return useState(`ntauth.raw-query:${route.path}`, () => useRequestURL().search.replace(/^\?/, "")).value;
}

export function signedOAuthQuery(search: string): string | undefined {
  return hasSignedOAuthQuery(search) ? search : undefined;
}

export function oauthQueryExpired(search: string, now: number = Date.now()): boolean {
  const exp = Number(new URLSearchParams(search).get("exp"));
  return Number.isFinite(exp) && exp > 0 && exp * 1000 <= now;
}

export function oauthClientId(search: string): string | undefined {
  return new URLSearchParams(search).get("client_id") ?? undefined;
}

/**
 * Full-page navigation to a URL returned by the server (the next OAuth step or the client's
 * redirect URI). Nuxt's navigateTo normalizes the encoding of the query, which would alter the
 * signed request; the browser keeps it byte for byte.
 */
export function leaveTo(url: string): Promise<void> {
  window.location.assign(url);
  return new Promise(() => undefined);
}
