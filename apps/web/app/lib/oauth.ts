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

/**
 * The API refused the signed request itself (altered, expired, or signed with a retired secret):
 * `422 VALIDATION_ERROR` on `/oauthQuery` from /api/v1/oauth/* (lot L4), or a Better Auth `400`.
 */
export function isSignedQueryRefusal(error: {
  status: number;
  code: string;
  issues: readonly { path: string }[];
}): boolean {
  if (error.code === "VALIDATION_ERROR") return error.issues.some(issue => issue.path === "/oauthQuery");
  return error.status === 400 && error.code !== "ORGANIZATION_CONTEXT_INVALID";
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
