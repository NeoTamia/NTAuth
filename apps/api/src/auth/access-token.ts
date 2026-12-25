// Frozen by the socle (spec 6.5). Lot L4 implements the real verifier (JWKS in memory, one SQL query
// for session, user and `jti` revocation, SEC-14); lot L3 consumes it for effective-policies.
import type { AccessTokenClaims } from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";

export interface VerifiedAccessToken {
  claims: AccessTokenClaims;
}

export interface AccessTokenVerifier {
  /** Throws `DomainError("INVALID_TOKEN")` for any invalid, expired or revoked token. */
  verify(token: string): Promise<VerifiedAccessToken>;
}

/** Until L4 lands: every Bearer token is refused (never accepted on error). */
export const rejectingAccessTokenVerifier: AccessTokenVerifier = {
  async verify() {
    throw new DomainError("INVALID_TOKEN");
  },
};

/** `Authorization: Bearer <token>` value, or undefined. */
export function bearerToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  const match = header ? /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header) : null;
  return match?.[1];
}
