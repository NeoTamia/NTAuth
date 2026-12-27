// Protocol settings of the NTAuth authorization server (spec 1.5, 3.4, SEC-21, SEC-35). Better Auth's
// defaults (access token 3 600 s, code 600 s) are never relied on: every lifetime is explicit.
import { OAUTH_SCOPES, SERVICE_AUDIENCES } from "@neotamia/permissions";
import type { AuthPathRule } from "../paths";

export const OAUTH_LIFETIMES = Object.freeze({
  accessTokenExpiresIn: 15 * 60,
  idTokenExpiresIn: 15 * 60,
  codeExpiresIn: 5 * 60,
  /** Must outlive the code: a user who stays 6 min on /sign-in still resumes the authorization (S0). */
  signedQueryExpiresIn: 10 * 60,
  refreshTokenExpiresIn: 30 * 24 * 60 * 60,
  /** No grace window: presenting a rotated refresh token always revokes the family. */
  refreshTokenReuseInterval: 0,
});

/** Lazy rotation of the signing key, and how long a retired key stays published (P9, SEC-35). */
export const SIGNING_KEYS = Object.freeze({
  alg: "ES256" as const,
  rotationIntervalSeconds: 90 * 24 * 60 * 60,
  gracePeriodSeconds: 24 * 60 * 60,
});

/** Organization choice of one authorization request (P7 step 5). */
export const AUTHORIZATION_CONTEXT_TTL_SECONDS = 10 * 60;

/** Pages of apps/web that Better Auth redirects to (SEC-08). */
export const OAUTH_PAGES = Object.freeze({
  login: "/sign-in",
  postLogin: "/select-organization",
  consent: "/consent",
  error: "/error",
});

/** Token prefixes, recognisable by secret scanners and in logs (SEC-31). */
export const OAUTH_PREFIXES = Object.freeze({
  clientSecret: "ntauth_client_",
  refreshToken: "ntauth_refresh_",
  opaqueAccessToken: "ntauth_access_",
});

export const OAUTH_GRANT_TYPES = ["authorization_code", "refresh_token"] as const;
export const OAUTH_SUPPORTED_SCOPES = [...OAUTH_SCOPES];
/** Every service audience is a Better Auth resource (RFC 8707), linked per client. */
export const OAUTH_RESOURCES = Object.values(SERVICE_AUDIENCES);

/** Access scope of a service (`ntscout:access`), required for any token of that service. */
export function serviceAccessScope(service: string): string {
  return `${service}:access`;
}

/**
 * Better Auth paths the OAuth lot exposes (SEC-17 whitelist, spec 1.5). Everything else under
 * /api/auth answers 404, including introspection, registration and client management.
 */
export const OAUTH_AUTH_PATHS: readonly AuthPathRule[] = Object.freeze([
  { method: "GET", path: "/oauth2/authorize" },
  { method: "POST", path: "/oauth2/token" },
  { method: "POST", path: "/oauth2/consent" },
  { method: "POST", path: "/oauth2/continue" },
  { method: "GET", path: "/oauth2/userinfo" },
  { method: "POST", path: "/oauth2/userinfo" },
  { method: "POST", path: "/oauth2/revoke" },
  { method: "GET", path: "/oauth2/end-session" },
  { method: "GET", path: "/jwks" },
  { method: "GET", path: "/.well-known/openid-configuration" },
]);
