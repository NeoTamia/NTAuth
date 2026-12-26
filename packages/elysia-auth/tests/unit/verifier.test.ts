// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: cache and refusal order is what these tests check.
import { beforeEach, describe, expect, test } from "bun:test";
import { SignJWT, generateKeyPair } from "jose";
import { NTAuthError, createNTAuthVerifier, type NTAuthErrorCode, type NTAuthVerifier } from "@/index";
import {
  AUDIENCE,
  ISSUER,
  JWKS_URL,
  ORGANIZATION_ID,
  ORIGIN,
  SERVICE,
  SUBJECT,
  bearer,
  createFakeNTAuth,
  randomId,
  verifierOptions,
  type FakeNTAuth,
} from "../support/fake-ntauth";

let fake: FakeNTAuth;
let verifier: NTAuthVerifier;

beforeEach(async () => {
  fake = await createFakeNTAuth();
  verifier = createNTAuthVerifier(verifierOptions(fake));
});

async function refusal(promise: Promise<unknown>): Promise<NTAuthError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof NTAuthError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
}

async function expectRefused(token: string, code: NTAuthErrorCode, target: NTAuthVerifier = verifier) {
  const error = await refusal(target.authenticate(bearer(token)));
  expect(error.code).toBe(code);
  return error;
}

describe("SEC-02 baseUrl and issuer are separate options", () => {
  test("accepts a token in the Better Auth 1.7.32 format with only baseUrl, audience and service", async () => {
    const token = await fake.signAccessToken();
    const context = await verifier.authenticate(bearer(token));

    expect(context.subject).toBe(SUBJECT);
    expect(context.organizationId).toBe(ORGANIZATION_ID);
    expect(context.claims.iss).toBe(ISSUER);
    expect(context.claims.aud).toEqual([AUDIENCE, `${ISSUER}/oauth2/userinfo`]);
    expect(context.scopes).toEqual(["openid", "offline_access", "ntscout:access"]);
    expect(fake.calls.map(call => call.url.href)).toEqual([
      JWKS_URL,
      `${ORIGIN}/api/v1/iam/effective-policies?organization_id=${ORGANIZATION_ID}&service=${SERVICE}`,
    ]);
  });

  test("refuses the same token when the issuer option names another issuer", async () => {
    const other = createNTAuthVerifier(verifierOptions(fake, { issuer: "https://autre" }));
    const error = await expectRefused(await fake.signAccessToken(), "INVALID_TOKEN", other);
    expect(error.status).toBe(401);
  });

  test("an explicit issuer equal to the token's iss is accepted", async () => {
    const explicit = createNTAuthVerifier(verifierOptions(fake, { issuer: ISSUER }));
    await expect(explicit.authenticate(bearer(await fake.signAccessToken()))).resolves.toBeDefined();
  });

  test("refuses a token signed by a key outside the JWKS, even with a known kid", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    await expectRefused(await fake.signAccessToken({ key: privateKey }), "INVALID_TOKEN");
  });

  test("refuses alg HS256 and alg none", async () => {
    const hs256 = await new SignJWT({ sub: SUBJECT })
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt", kid: "key-1" })
      .sign(new TextEncoder().encode("a".repeat(32)));
    await expectRefused(hs256, "INVALID_TOKEN");
    const [, payload] = (await fake.signAccessToken()).split(".");
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url")}.${payload}.`;
    await expectRefused(none, "INVALID_TOKEN");
  });

  test("refuses another audience and accepts a single-string audience", async () => {
    await expectRefused(
      await fake.signAccessToken({ claims: { aud: ["urn:neotamia:service:other"] } }),
      "INVALID_TOKEN"
    );
    await expect(
      verifier.authenticate(bearer(await fake.signAccessToken({ claims: { aud: AUDIENCE } })))
    ).resolves.toBeDefined();
  });

  test("refuses another service", async () => {
    await expectRefused(await fake.signAccessToken({ claims: { service: "other" } }), "INVALID_TOKEN");
  });

  test("refuses a token expired beyond the tolerance and accepts one within it", async () => {
    await expectRefused(await fake.signAccessToken({ expiresIn: -6 }), "INVALID_TOKEN");
    const now = Math.floor(Date.now() / 1000);
    // Checked locally: the NTAuth API applies its own clock rules to effective-policies.
    await expect(
      verifier.verifyAccessToken(await fake.signAccessToken({ issuedAt: now - 900, expiresIn: 897 }))
    ).resolves.toBeDefined();
  });
});

describe("access token checks", () => {
  test("requires the at+jwt type", async () => {
    await expectRefused(await fake.signAccessToken({ header: { typ: "JWT" } }), "INVALID_TOKEN");
    await expectRefused(await fake.signAccessToken({ header: { typ: undefined } }), "INVALID_TOKEN");
  });

  test("refuses a token used before nbf or issued in the future, beyond the tolerance", async () => {
    const now = Math.floor(Date.now() / 1000);
    await expectRefused(await fake.signAccessToken({ claims: { nbf: now + 60 } }), "INVALID_TOKEN");
    await expectRefused(await fake.signAccessToken({ issuedAt: now + 60 }), "INVALID_TOKEN");
    await expect(
      verifier.verifyAccessToken(await fake.signAccessToken({ claims: { nbf: now + 3 } }))
    ).resolves.toBeDefined();
  });

  test("accepts a token without sid (offline_access refresh after the NTAuth session ended)", async () => {
    await expect(verifier.verifyAccessToken(await fake.signAccessToken({ omit: ["sid"] }))).resolves.toBeDefined();
  });

  test.each(["sub", "azp", "client_id", "exp", "iat", "jti", "organization_id", "service", "scope", "aud"])(
    "refuses a token without %s",
    async claim => {
      await expectRefused(await fake.signAccessToken({ omit: [claim] }), "INVALID_TOKEN");
    }
  );

  test.each([
    ["organization_id", "not-a-uuid"],
    ["organization_id", 42],
    ["sub", "has spaces"],
    ["jti", "short"],
    ["scope", ["ntscout:access"]],
    ["scope", "two  spaces"],
    ["sid", ""],
    ["exp", "900"],
    ["aud", []],
  ] as const)("refuses %s = %p", async (claim, value) => {
    await expectRefused(await fake.signAccessToken({ claims: { [claim]: value } }), "INVALID_TOKEN");
  });

  test("SEC-19 does not require policies_etag and refuses claims outside the contract", async () => {
    await expect(verifier.verifyAccessToken(await fake.signAccessToken())).resolves.toBeDefined();
    await expectRefused(await fake.signAccessToken({ claims: { policies_etag: "x".repeat(43) } }), "INVALID_TOKEN");
    await expectRefused(await fake.signAccessToken({ claims: { roles: ["admin"] } }), "INVALID_TOKEN");
  });

  test("checks required scopes and names them in the challenge", async () => {
    const scoped = createNTAuthVerifier(verifierOptions(fake, { requiredScopes: ["ntscout:access", "email"] }));
    const error = await expectRefused(await fake.signAccessToken(), "INSUFFICIENT_SCOPE", scoped);
    expect(error.status).toBe(403);
    expect(error.challenge()).toBe('Bearer error="insufficient_scope", scope="ntscout:access email"');
    expect(fake.callsTo("/api/v1/iam/effective-policies")).toHaveLength(0);
  });

  test("verifyAccessToken never calls effective-policies", async () => {
    const claims = await verifier.verifyAccessToken(await fake.signAccessToken());
    expect(claims.sub).toBe(SUBJECT);
    expect(fake.callsTo("/api/v1/iam/effective-policies")).toHaveLength(0);
  });
});

describe("bearer credentials", () => {
  test("no credentials or another scheme: AUTHENTICATION_REQUIRED with a bare challenge", async () => {
    const cases: Record<string, string>[] = [
      {},
      { authorization: "Basic dXNlcjpwYXNz" },
      { authorization: "Bearertoken" },
    ];
    for (const headers of cases) {
      const error = await refusal(verifier.authenticate(new Request("https://ntscout.example.test/", { headers })));
      expect(error.code).toBe("AUTHENTICATION_REQUIRED");
      expect(error.challenge()).toBe("Bearer");
    }
  });

  test("malformed bearer credentials: INVALID_TOKEN", async () => {
    for (const authorization of ["Bearer", "Bearer a b", "Bearer <script>", `Bearer ${"a".repeat(9000)}`]) {
      const error = await refusal(
        verifier.authenticate(new Request("https://ntscout.example.test/", { headers: { authorization } }))
      );
      expect(error.code).toBe("INVALID_TOKEN");
      expect(error.challenge()).toBe('Bearer error="invalid_token"');
    }
  });

  test("the scheme is case-insensitive", async () => {
    const token = await fake.signAccessToken();
    const request = new Request("https://ntscout.example.test/", { headers: { authorization: `bearer ${token}` } });
    await expect(verifier.authenticate(request)).resolves.toBeDefined();
  });
});

describe("JWKS", () => {
  test("is downloaded once and reused across requests", async () => {
    for (let index = 0; index < 3; index += 1) await verifier.verifyAccessToken(await fake.signAccessToken());
    expect(fake.callsTo("/api/auth/jwks")).toHaveLength(1);
  });

  test("an unknown kid triggers one reload, then the cooldown applies", async () => {
    await verifier.verifyAccessToken(await fake.signAccessToken());
    const unknown = await fake.signAccessToken({ header: { kid: "key-2" } });
    await expectRefused(unknown, "INVALID_TOKEN");
    await expectRefused(unknown, "INVALID_TOKEN");
    expect(fake.callsTo("/api/auth/jwks").length).toBeLessThanOrEqual(2);
  });

  test("NTAuth unreachable, failing or slow on the JWKS: 503 NTAUTH_UNAVAILABLE", async () => {
    for (const mode of ["network", "error", "invalid-json"] as const) {
      fake.state.jwksMode = mode;
      const fresh = createNTAuthVerifier(verifierOptions(fake));
      await expectRefused(await fake.signAccessToken(), "NTAUTH_UNAVAILABLE", fresh);
    }
    fake.state.jwksMode = "hang";
    const slow = createNTAuthVerifier(verifierOptions(fake, { timeoutMs: 50 }));
    await expectRefused(await fake.signAccessToken(), "NTAUTH_UNAVAILABLE", slow);
  });

  test("a static JWKS needs no network for the keys", async () => {
    const local = createNTAuthVerifier(verifierOptions(fake, { jwks: fake.jwks }));
    await local.verifyAccessToken(await fake.signAccessToken());
    expect(fake.callsTo("/api/auth/jwks")).toHaveLength(0);
  });

  test("a JWKS answer from a redirect is not followed", async () => {
    const redirecting = createNTAuthVerifier({
      ...verifierOptions(fake),
      fetch: async (_input, init) => {
        expect(init?.redirect).toBe("manual");
        return new Response(null, { status: 302, headers: { location: "https://evil.example.test/jwks" } });
      },
    });
    await expectRefused(await fake.signAccessToken(), "NTAUTH_UNAVAILABLE", redirecting);
  });
});

test("tokens carry random 32-character identifiers, as Better Auth issues them", () => {
  expect(randomId()).toMatch(/^[A-Za-z0-9]{32}$/);
});
