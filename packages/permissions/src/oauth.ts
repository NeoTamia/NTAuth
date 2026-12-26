/**
 * Closed OAuth scope catalogue (spec 3.4). Descriptions are shown to end users on the consent
 * page, hence in French. Tokens never carry roles, policies or client metadata.
 */
export const OAUTH_SCOPE_CATALOG = Object.freeze({
  openid: { claims: ["sub"], description: "Vous identifier avec votre compte NeoTamia." },
  profile: { claims: ["name"], description: "Voir votre nom." },
  email: { claims: ["email", "email_verified"], description: "Voir votre adresse email." },
  offline_access: { claims: [], description: "Rester connecté sans vous redemander votre mot de passe." },
  "ntscout:access": {
    claims: ["organization_id", "service"],
    description: "Accéder à NTScout pour l'organisation choisie.",
  },
} as const);

export type OAuthScope = keyof typeof OAUTH_SCOPE_CATALOG;

export const OAUTH_SCOPES = Object.freeze(Object.keys(OAUTH_SCOPE_CATALOG) as OAuthScope[]);

export const NTSCOUT_SERVICE = "ntscout" as const;
export const NTSCOUT_AUDIENCE = "urn:neotamia:service:ntscout" as const;

/** Service key to audience (Better Auth resource identifier). Adding a service is a release. */
export const SERVICE_AUDIENCES: Readonly<Record<string, string>> = Object.freeze({
  [NTSCOUT_SERVICE]: NTSCOUT_AUDIENCE,
});

/**
 * Exact claim set of an NTAuth access token (no `policies_etag`, decision D2 / SEC-19). Every claim is
 * present except `sid`, absent once an `offline_access` refresh family has outlived its session.
 */
export const NTAUTH_ACCESS_TOKEN_CLAIMS = Object.freeze([
  "iss",
  "sub",
  "aud",
  "azp",
  "client_id",
  "exp",
  "iat",
  "jti",
  "sid",
  "organization_id",
  "service",
  "scope",
] as const);

export function isOAuthScope(value: string): value is OAuthScope {
  return Object.hasOwn(OAUTH_SCOPE_CATALOG, value);
}

/** Keeps requested scopes that are both in the catalogue and allowed, in request order. */
export function filterOAuthScopes(requested: readonly string[], allowed: readonly OAuthScope[]): OAuthScope[] {
  const allowedScopes = new Set<string>(allowed);
  return requested.filter((scope): scope is OAuthScope => isOAuthScope(scope) && allowedScopes.has(scope));
}

export function audienceForService(service: string): string | undefined {
  return Object.hasOwn(SERVICE_AUDIENCES, service) ? SERVICE_AUDIENCES[service] : undefined;
}
