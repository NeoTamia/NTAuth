// SEC-14 and SEC-19: the AccessTokenVerifier lot L3 consumes. Tokens are forged with the server's own
// signing key (the `jwt` plugin's signJWT), so each refusal comes from the claim or state under test.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { NTSCOUT_AUDIENCE } from "@neotamia/permissions";
import { signJWT } from "better-auth/plugins";
import { eq } from "drizzle-orm";
import { SignJWT, generateKeyPair } from "jose";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { TEST_ISSUER } from "../../support/env";
import {
  backend,
  browser,
  createOAuthRuntime,
  decodeJwt,
  exchangeCode,
  formPost,
  prepareOAuthWorld,
  runAuthorization,
  type OAuthFixture,
} from "./support";

const queries: string[] = [];
let runtime: Runtime;
let fixture: OAuthFixture;
let token: string;
let claims: Record<string, unknown>;

beforeAll(async () => {
  runtime = await createOAuthRuntime({ overrides: { onQuery: query => queries.push(query) } });
});
afterAll(async () => {
  await runtime.close();
});
beforeEach(async () => {
  fixture = await prepareOAuthWorld(runtime);
  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  token = (await exchangeCode(backend(runtime), flow)).body.access_token;
  claims = decodeJwt(token).payload;
});

function jti(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

function verifier() {
  const binding = oauthBindingOf(runtime.auth);
  if (!binding) throw new Error("OAuth extension missing");
  return binding.runtime.verifier;
}

async function outcome(candidate: string): Promise<string> {
  try {
    const verified = await verifier().verify(candidate);
    return verified.claims.organization_id ? "ok" : "no-org";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

/** A token signed by the server key with the given claims (and `typ: at+jwt` unless told otherwise). */
async function forge(payload: Record<string, unknown>, header: Record<string, unknown> = { typ: "at+jwt" }) {
  const context = await runtime.auth.$context;
  const options = context.getPlugin("jwt")?.options;
  return signJWT(
    { context } as Parameters<typeof signJWT>[0],
    { options, payload, header } as Parameters<typeof signJWT>[1]
  );
}

describe("SEC-14 access token verifier", () => {
  test("SEC-14 a valid token costs one SQL query once the keys are in memory", async () => {
    expect(await outcome(token)).toBe("ok");
    queries.length = 0;
    expect(await outcome(token)).toBe("ok");
    expect(queries.length).toBe(1);
    expect(queries.some(query => /jwks/i.test(query))).toBe(false);
  });

  test("SEC-19 the verified claims are exactly the contract set", async () => {
    const verified = await verifier().verify(token);
    expect(Object.keys(verified.claims).toSorted()).toEqual(Object.keys(claims).toSorted());
    expect(verified.claims).not.toHaveProperty("policies_etag");
  });

  test("SEC-14 forged or altered tokens are refused", async () => {
    const base = { ...claims };
    expect(await outcome(await forge(base))).toBe("ok");
    expect(await outcome(await forge({ ...base, aud: ["urn:neotamia:service:other"] }))).toBe("INVALID_TOKEN");
    expect(await outcome(await forge({ ...base, service: "other" }))).toBe("INVALID_TOKEN");
    expect(await outcome(await forge({ ...base, policies_etag: "x" }))).toBe("INVALID_TOKEN");
    expect(await outcome(await forge({ ...base, iss: "https://other.example.test/api/auth" }))).toBe("INVALID_TOKEN");
    expect(await outcome(await forge({ ...base, organization_id: "not-a-uuid" }))).toBe("INVALID_TOKEN");
    expect(await outcome(await forge(base, { typ: "JWT" }))).toBe("INVALID_TOKEN");
    const { privateKey } = await generateKeyPair("ES256");
    const foreign = await new SignJWT(base)
      .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: String(decodeJwt(token).header.kid) })
      .sign(privateKey);
    expect(await outcome(foreign)).toBe("INVALID_TOKEN");
    const hmac = await new SignJWT(base)
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
      .sign(new TextEncoder().encode("x".repeat(32)));
    expect(await outcome(hmac)).toBe("INVALID_TOKEN");
    const [header, payload] = token.split(".");
    expect(await outcome(`${header}.${payload}.AAAA`)).toBe("INVALID_TOKEN");
    expect(claims.aud).toEqual([NTSCOUT_AUDIENCE, `${TEST_ISSUER}/oauth2/userinfo`]);
  });

  test("SEC-14 revoked jti, ended session and suspended user are refused", async () => {
    await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token,
      token_type_hint: "access_token",
    });
    expect(await outcome(token)).toBe("INVALID_TOKEN");
    const second = await forge({ ...claims, jti: crypto.randomUUID().replaceAll("-", "") });
    expect(await outcome(second)).toBe("ok");
    await runtime.connection.db
      .update(schema.user)
      .set({ status: "suspended" })
      .where(eq(schema.user.id, fixture.alice.id));
    expect(await outcome(second)).toBe("INVALID_TOKEN");
    await runtime.connection.db
      .update(schema.user)
      .set({ status: "active" })
      .where(eq(schema.user.id, fixture.alice.id));
    const online = await forge({
      ...claims,
      jti: crypto.randomUUID().replaceAll("-", ""),
      scope: "openid ntscout:access",
    });
    expect(await outcome(online)).toBe("ok");
    await runtime.connection.db.delete(schema.session).where(eq(schema.session.id, String(claims.sid)));
    // Without offline_access the token ends with its session; with it, with its refresh family.
    expect(await outcome(online)).toBe("INVALID_TOKEN");
    expect(await outcome(second)).toBe("ok");
    await runtime.connection.db
      .update(schema.oauthRefreshToken)
      .set({ revoked: new Date() })
      .where(eq(schema.oauthRefreshToken.userId, fixture.alice.id));
    expect(await outcome(second)).toBe("INVALID_TOKEN");
  });

  test("SEC-14 a token without sid is accepted only with offline_access and a live family of its organization", async () => {
    const { sid: _sid, ...sessionless } = claims;
    expect(await outcome(await forge({ ...sessionless, jti: jti() }))).toBe("ok");
    expect(await outcome(await forge({ ...sessionless, jti: jti(), scope: "openid ntscout:access" }))).toBe(
      "INVALID_TOKEN"
    );
    // The family is looked up by user, client and organization: another organization has none.
    expect(await outcome(await forge({ ...sessionless, jti: jti(), organization_id: fixture.beta.id }))).toBe(
      "INVALID_TOKEN"
    );
    expect(await outcome(await forge({ ...sessionless, jti: jti(), client_id: "other", azp: "other" }))).toBe(
      "INVALID_TOKEN"
    );
    expect(await outcome(await forge({ ...claims, jti: jti(), sid: "" }))).toBe("INVALID_TOKEN");
    const forged = await forge({ ...sessionless, jti: jti() });
    queries.length = 0;
    await verifier().verify(forged);
    expect(queries).toHaveLength(1);
  });
});
