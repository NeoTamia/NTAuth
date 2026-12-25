// Frozen by the socle (spec 6.5). The real verifier is lot L4's `createNTAuthAccessTokenVerifier`
// (JWKS in memory, one SQL query for session, user and `jti` revocation, SEC-14), wired in
// runtime.ts; lot L3 consumes it for effective-policies.
import type { AccessTokenClaims } from "@neotamia/ntauth-contracts";

export interface VerifiedAccessToken {
  claims: AccessTokenClaims;
}

export interface AccessTokenVerifier {
  /** Throws `DomainError("INVALID_TOKEN")` for any invalid, expired or revoked token. */
  verify(token: string): Promise<VerifiedAccessToken>;
}

/** `Authorization: Bearer <token>` value, or undefined. */
export function bearerToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  const match = header ? /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header) : null;
  return match?.[1];
}
