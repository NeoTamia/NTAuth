// Test double of the frozen AccessTokenVerifier (spec 6.3, L3): accepts ES256 tokens signed by a
// key generated for the test, with the issuer and the claim set of AccessTokenClaimsSchema.
import { AccessTokenClaimsSchema, type AccessTokenClaims } from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import { SignJWT, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { Value } from "typebox/value";
import type { AccessTokenVerifier } from "@/auth/access-token";

export async function createTestAccessTokens(issuer: string) {
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const verifier: AccessTokenVerifier = {
    async verify(token) {
      try {
        const { payload } = await jwtVerify(token, publicKey, { issuer, algorithms: ["ES256"], typ: "at+jwt" });
        if (!Value.Check(AccessTokenClaimsSchema, payload)) throw new Error("claims");
        return { claims: payload as AccessTokenClaims };
      } catch {
        throw new DomainError("INVALID_TOKEN");
      }
    },
  };
  async function sign(claims: Omit<AccessTokenClaims, "iss" | "iat" | "exp" | "jti"> & { expiresIn?: string }) {
    const { expiresIn, ...rest } = claims;
    return new SignJWT({ ...rest, jti: crypto.randomUUID().replaceAll("-", "") })
      .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "test" })
      .setIssuer(issuer)
      .setIssuedAt()
      .setExpirationTime(expiresIn ?? "15m")
      .sign(privateKey);
  }
  return { verifier, sign, publicJwk: await exportJWK(publicKey) };
}
