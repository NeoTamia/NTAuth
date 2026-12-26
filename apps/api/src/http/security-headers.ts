// SEC-30 (API side). Applied to every response, problems included.
export function securityHeaders(pathname: string): Record<string, string> {
  const headers: Record<string, string> = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
  };
  // Account and token responses are never cached. Discovery and JWKS (lot L4) set their own
  // public caching on the routes that serve them.
  if (pathname.startsWith("/api/v1") || pathname.startsWith("/api/auth")) headers["cache-control"] = "no-store";
  return headers;
}

/**
 * CORS without credentials for the endpoints OAuth clients call from a browser (token, revoke,
 * userinfo, JWKS, discovery), limited to OAUTH_CORS_ORIGINS. Cookie routes never answer CORS.
 */
const OAUTH_CORS_PATHS = new Set([
  "/api/auth/oauth2/token",
  "/api/auth/oauth2/revoke",
  "/api/auth/oauth2/userinfo",
  "/api/auth/jwks",
  "/api/auth/.well-known/openid-configuration",
  "/.well-known/openid-configuration",
  "/.well-known/oauth-authorization-server/api/auth",
]);

export function oauthCorsHeaders(
  pathname: string,
  origin: string | null,
  allowed: ReadonlySet<string>
): Record<string, string> | undefined {
  if (!origin || !OAUTH_CORS_PATHS.has(pathname) || !allowed.has(origin)) return undefined;
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "authorization, content-type",
    "access-control-max-age": "600",
    vary: "origin",
  };
}
