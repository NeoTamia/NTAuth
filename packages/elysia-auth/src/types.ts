import type { PolicyConditionContext, PolicyDecision, PolicyStatement } from "@neotamia/permissions";

/**
 * Claims of an NTAuth access token (Better Auth 1.7.32, spec 3.4). Mirrors `AccessTokenClaimsSchema`
 * of the private contracts package without importing it; a parity test keeps both in step.
 * `nbf` is not issued today but is checked with the clock tolerance when present.
 */
export interface NTAuthAccessTokenClaims {
  iss: string;
  sub: string;
  /** A list that also holds the userinfo endpoint when `openid` is granted. */
  aud: string | string[];
  azp: string;
  /** Same value as `azp`. */
  client_id: string;
  exp: number;
  iat: number;
  nbf?: number;
  jti: string;
  /** NTAuth session; absent once an `offline_access` refresh family has outlived it. */
  sid?: string;
  organization_id: string;
  service: string;
  scope: string;
}

export type NTAuthOrganizationRole = "owner" | "admin" | "member";

/** Condition variables returned by NTAuth with the effective policies (spec 3.2, `conditionContext`). */
export interface NTAuthConditionContext {
  user: { id: string; name: string; email: string; email_verified: boolean };
  organization: { id: string; slug: string; role: NTAuthOrganizationRole };
  service: { key: string };
}

/** Effective policies of the subject in the token's organization, for the configured service. */
export interface NTAuthEffectivePolicies {
  etag: string;
  statements: readonly PolicyStatement[];
  conditionContext: NTAuthConditionContext;
}

export interface NTAuthRequestContext {
  claims: NTAuthAccessTokenClaims;
  subject: string;
  organizationId: string;
  scopes: readonly string[];
  policies: { etag: string; statements: readonly PolicyStatement[] };
  /** Variables the policy conditions are evaluated against (`user.*`, `organization.*`, `service.*`). */
  conditionContext: PolicyConditionContext;
  /** Deny-first evaluation of the effective policies; never throws. */
  can(action: string, resource: string): PolicyDecision;
  /** Throws `NTAuthError("FORBIDDEN")` unless `can()` allows the request. */
  authorize(action: string, resource: string): void;
}

export interface NTAuthVerifier {
  /** Verifies the bearer token, loads the effective policies; throws `NTAuthError`. */
  authenticate(request: Request): Promise<NTAuthRequestContext>;
  /** Verifies an access token locally (signature, claims, scopes) without calling NTAuth. */
  verifyAccessToken(token: string): Promise<NTAuthAccessTokenClaims>;
  /** Drops cached effective policies: one subject in one organization, or everything. */
  invalidate(scope?: { subject: string; organizationId: string }): void;
}
