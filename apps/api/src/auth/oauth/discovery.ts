// Discovery and JWKS answers (spec 1.5, SEC-17, SEC-35). Better Auth's metadata announces endpoints
// NTAuth keeps closed (introspection, registration) and features it does not offer (DPoP, back-channel
// logout, private_key_jwt); the document is reduced to what the whitelist serves.
const REMOVED_METADATA = [
  "introspection_endpoint",
  "introspection_endpoint_auth_methods_supported",
  "introspection_endpoint_auth_signing_alg_values_supported",
  "registration_endpoint",
  "dpop_signing_alg_values_supported",
  "backchannel_logout_supported",
  "backchannel_logout_session_supported",
  "token_endpoint_auth_signing_alg_values_supported",
  "revocation_endpoint_auth_signing_alg_values_supported",
] as const;

/** Client authentication NTAuth supports: public clients with PKCE, confidential clients with a secret. */
export const TOKEN_ENDPOINT_AUTH_METHODS = ["none", "client_secret_basic", "client_secret_post"] as const;
const PROMPT_VALUES = ["none", "login", "consent"];

export function filterDiscoveryDocument(document: Record<string, unknown>): Record<string, unknown> {
  const filtered: Record<string, unknown> = { ...document };
  for (const key of REMOVED_METADATA) delete filtered[key];
  filtered.token_endpoint_auth_methods_supported = [...TOKEN_ENDPOINT_AUTH_METHODS];
  filtered.revocation_endpoint_auth_methods_supported = [...TOKEN_ENDPOINT_AUTH_METHODS];
  if (Array.isArray(filtered.prompt_values_supported)) filtered.prompt_values_supported = [...PROMPT_VALUES];
  return filtered;
}

export const PUBLIC_CACHE_CONTROL = "public, max-age=300, stale-while-revalidate=60";

function etagMatches(header: string | null, etag: string): boolean {
  if (!header) return false;
  if (header.trim() === "*") return true;
  return header.split(",").some(candidate => candidate.trim().replace(/^W\//, "") === etag);
}

/** JSON with a strong ETag and public caching; `If-None-Match` (strong or weak) answers 304. */
export function publicCacheResponse(request: Request, body: unknown): Response {
  const text = JSON.stringify(body);
  const etag = `"${new Bun.CryptoHasher("sha256").update(text).digest("base64url")}"`;
  const headers = { "cache-control": PUBLIC_CACHE_CONTROL, etag, vary: "accept-encoding" };
  if (etagMatches(request.headers.get("if-none-match"), etag)) return new Response(null, { status: 304, headers });
  return new Response(request.method === "HEAD" ? null : text, {
    status: 200,
    headers: { ...headers, "content-type": "application/json" },
  });
}
