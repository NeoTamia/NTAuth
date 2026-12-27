// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: cache and refusal order is what these tests check.
import { afterEach, beforeEach, describe, expect, setSystemTime, spyOn, test } from "bun:test";
import { NTAuthError, POLICY_CACHE_MAX_ENTRIES, createNTAuthVerifier, type NTAuthVerifier } from "@/index";
import { LruCache } from "@/lru";
import {
  ORGANIZATION_ID,
  READ_REPORTS,
  SUBJECT,
  bearer,
  createFakeNTAuth,
  verifierOptions,
  type FakeNTAuth,
} from "../support/fake-ntauth";

const POLICIES_PATH = "/api/v1/iam/effective-policies";
let fake: FakeNTAuth;
let verifier: NTAuthVerifier;

beforeEach(async () => {
  fake = await createFakeNTAuth();
  verifier = createNTAuthVerifier(verifierOptions(fake));
});

afterEach(() => setSystemTime());

async function refusalCode(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof NTAuthError) return error.code;
    throw error;
  }
  return "accepted";
}

describe("SEC-14 effective-policies cache", () => {
  test("two requests within the TTL make one call; after it, If-None-Match and 304 are accepted", async () => {
    const start = Date.now();
    setSystemTime(start);
    const token = await fake.signAccessToken();
    const first = await verifier.authenticate(bearer(token));
    await verifier.authenticate(bearer(token));
    expect(fake.callsTo(POLICIES_PATH)).toHaveLength(1);
    expect(fake.callsTo(POLICIES_PATH)[0]?.headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(fake.callsTo(POLICIES_PATH)[0]?.headers.get("if-none-match")).toBeNull();

    setSystemTime(start + 5_001);
    const revalidated = await verifier.authenticate(bearer(token));
    const calls = fake.callsTo(POLICIES_PATH);
    expect(calls).toHaveLength(2);
    expect(calls[1]?.headers.get("if-none-match")).toBe(first.policies.etag);
    expect(revalidated.policies).toEqual(first.policies);

    // The 304 renewed the entry for another TTL.
    setSystemTime(start + 9_000);
    await verifier.authenticate(bearer(token));
    expect(fake.callsTo(POLICIES_PATH)).toHaveLength(2);
  });

  test("the cache key is (subject, organization, service, jti): another organization is fetched", async () => {
    await verifier.authenticate(bearer(await fake.signAccessToken()));
    await verifier.authenticate(
      bearer(await fake.signAccessToken({ claims: { organization_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7" } }))
    );
    await verifier.authenticate(bearer(await fake.signAccessToken({ claims: { sub: "AnotherUser123" } })));
    expect(fake.callsTo(POLICIES_PATH)).toHaveLength(3);
  });

  test("SEC-24 V2-11 a revoked token never rides on the entry another token of the user renews", async () => {
    const start = Date.now();
    setSystemTime(start);
    const stolen = await fake.signAccessToken();
    const legitimate = await fake.signAccessToken();
    expect(await refusalCode(verifier.authenticate(bearer(stolen)))).toBe("accepted");
    fake.revoke(String(JSON.parse(Buffer.from(stolen.split(".")[1] ?? "", "base64url").toString()).jti));
    // The legitimate token keeps an entry fresh for the same (subject, organization, service); the
    // stolen one is refused once its own entry is older than the TTL (5 s), the documented bound.
    for (let step = 1; step <= 6; step += 1) {
      setSystemTime(start + step * 5_001);
      expect(await refusalCode(verifier.authenticate(bearer(legitimate)))).toBe("accepted");
      expect(await refusalCode(verifier.authenticate(bearer(stolen)))).toBe("INVALID_TOKEN");
    }
    // Each token has its own entry: another token of the user is fetched.
    expect(fake.callsTo(POLICIES_PATH).length).toBeGreaterThanOrEqual(8);
  });

  test("a weak ETag from a compressing proxy is accepted", async () => {
    fake.state.weakEtag = true;
    const context = await verifier.authenticate(bearer(await fake.signAccessToken()));
    expect(context.policies.etag).toMatch(/^"[0-9a-f]{64}"$/);
  });

  test("invalidate() drops the entry", async () => {
    const token = await fake.signAccessToken();
    await verifier.authenticate(bearer(token));
    verifier.invalidate({ subject: SUBJECT, organizationId: ORGANIZATION_ID });
    await verifier.authenticate(bearer(token));
    verifier.invalidate();
    await verifier.authenticate(bearer(token));
    expect(fake.callsTo(POLICIES_PATH)).toHaveLength(3);
  });

  test("a TTL of 0 revalidates every request with If-None-Match", async () => {
    const uncached = createNTAuthVerifier(verifierOptions(fake, { policyCacheTtlMs: 0 }));
    const token = await fake.signAccessToken();
    await uncached.authenticate(bearer(token));
    await uncached.authenticate(bearer(token));
    expect(fake.callsTo(POLICIES_PATH)[1]?.headers.get("if-none-match")).toMatch(/^"[0-9a-f]{64}"$/);
  });
});

describe("SEC-19 revocation reaches the resource server within the TTL", () => {
  test("a revoked grant is refused once the TTL is over", async () => {
    const start = Date.now();
    setSystemTime(start);
    const token = await fake.signAccessToken();
    expect((await verifier.authenticate(bearer(token))).can("ntscout:report:read", "ntscout:report:42").allowed).toBe(
      true
    );
    fake.subject(SUBJECT, ORGANIZATION_ID).statements = [];

    setSystemTime(start + 5_001);
    const after = await verifier.authenticate(bearer(token));
    expect(after.can("ntscout:report:read", "ntscout:report:42")).toMatchObject({
      allowed: false,
      reason: "implicit_deny",
    });
  });

  test("a revoked token (401 from NTAuth) is refused and its entry dropped", async () => {
    const start = Date.now();
    setSystemTime(start);
    const token = await fake.signAccessToken();
    await verifier.authenticate(bearer(token));
    const [, payload] = token.split(".");
    fake.revoke(JSON.parse(Buffer.from(payload ?? "", "base64url").toString()).jti);

    setSystemTime(start + 5_001);
    expect(await refusalCode(verifier.authenticate(bearer(token)))).toBe("INVALID_TOKEN");
    // No If-None-Match on the next call: the entry was dropped.
    expect(await refusalCode(verifier.authenticate(bearer(token)))).toBe("INVALID_TOKEN");
    expect(fake.callsTo(POLICIES_PATH).at(-1)?.headers.get("if-none-match")).toBeNull();
  });
});

describe("never grants access on error", () => {
  test.each([
    ["unauthorized", "INVALID_TOKEN"],
    ["forbidden", "FORBIDDEN"],
    ["error", "NTAUTH_UNAVAILABLE"],
    ["network", "NTAUTH_UNAVAILABLE"],
    ["invalid-json", "NTAUTH_UNAVAILABLE"],
  ] as const)("NTAuth answering %s gives %s", async (mode, code) => {
    fake.state.policiesMode = mode;
    expect(await refusalCode(verifier.authenticate(bearer(await fake.signAccessToken())))).toBe(code);
  });

  test("a timeout gives 503 NTAUTH_UNAVAILABLE", async () => {
    fake.state.policiesMode = "hang";
    const slow = createNTAuthVerifier(verifierOptions(fake, { timeoutMs: 50 }));
    const started = performance.now();
    expect(await refusalCode(slow.authenticate(bearer(await fake.signAccessToken())))).toBe("NTAUTH_UNAVAILABLE");
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  test("a stale entry is not served when NTAuth fails after the TTL", async () => {
    const start = Date.now();
    setSystemTime(start);
    const token = await fake.signAccessToken();
    await verifier.authenticate(bearer(token));
    fake.state.policiesMode = "error";
    setSystemTime(start + 5_001);
    expect(await refusalCode(verifier.authenticate(bearer(token)))).toBe("NTAUTH_UNAVAILABLE");
  });

  test("a redirect is not followed with the bearer token", async () => {
    const redirecting = createNTAuthVerifier({
      ...verifierOptions(fake, { jwks: fake.jwks }),
      fetch: async (_input, init) => {
        expect(init?.redirect).toBe("manual");
        return new Response(null, { status: 307, headers: { location: "https://evil.example.test/" } });
      },
    });
    expect(await refusalCode(redirecting.authenticate(bearer(await fake.signAccessToken())))).toBe(
      "NTAUTH_UNAVAILABLE"
    );
  });

  const valid = {
    etag: `"${"b".repeat(64)}"`,
    organizationId: ORGANIZATION_ID,
    service: "ntscout",
    subjectUserId: SUBJECT,
    policies: [],
    statements: [READ_REPORTS],
    conditionContext: {
      user: { id: SUBJECT, name: "Alice", email: "alice@example.test", email_verified: true },
      organization: { id: ORGANIZATION_ID, slug: "acme", role: "member" },
      service: { key: "ntscout" },
    },
  };

  test.each([
    ["another subject", { subjectUserId: "SomeoneElse" }],
    ["another organization", { organizationId: "7c9e6679-7425-40de-944b-e07fc1f90ae7" }],
    ["another service", { service: "other" }],
    ["an invalid etag", { etag: "abc" }],
    ["no policies list", { policies: undefined }],
    ["a statement of another service", { statements: [{ ...READ_REPORTS, actions: ["other:report:read"] }] }],
    ["an invalid statement", { statements: [{ effect: "Allow", actions: [], resources: [] }] }],
    ["statements that are not a list", { statements: {} }],
    ["no condition context", { conditionContext: undefined }],
    [
      "a condition context of another user",
      { conditionContext: { ...valid.conditionContext, user: { ...valid.conditionContext.user, id: "SomeoneElse" } } },
    ],
    [
      "an unknown organization role",
      {
        conditionContext: {
          ...valid.conditionContext,
          organization: { ...valid.conditionContext.organization, role: "root" },
        },
      },
    ],
  ])("an answer with %s gives 503", async (_label, change) => {
    const body = { ...valid, ...change };
    const answering = createNTAuthVerifier({
      ...verifierOptions(fake, { jwks: fake.jwks }),
      fetch: async () => Response.json(body, { headers: { etag: typeof body.etag === "string" ? body.etag : "" } }),
    });
    expect(await refusalCode(answering.authenticate(bearer(await fake.signAccessToken())))).toBe("NTAUTH_UNAVAILABLE");
  });

  test("an ETag header that differs from the body, or an oversized body, gives 503", async () => {
    for (const response of [
      () => Response.json(valid, { headers: { etag: `"${"c".repeat(64)}"` } }),
      () => new Response("x".repeat(1024 * 1024 + 1), { headers: { "content-type": "application/json" } }),
    ]) {
      const answering = createNTAuthVerifier({
        ...verifierOptions(fake, { jwks: fake.jwks }),
        fetch: async () => response(),
      });
      expect(await refusalCode(answering.authenticate(bearer(await fake.signAccessToken())))).toBe(
        "NTAUTH_UNAVAILABLE"
      );
    }
  });

  test("unknown members of the answer are ignored, so NTAuth can add fields", async () => {
    const answering = createNTAuthVerifier({
      ...verifierOptions(fake, { jwks: fake.jwks }),
      fetch: async () => Response.json({ ...valid, addedLater: true }, { headers: { etag: valid.etag } }),
    });
    await expect(answering.authenticate(bearer(await fake.signAccessToken()))).resolves.toBeDefined();
  });
});

describe("policy evaluation", () => {
  test("can() is deny-first and authorize() throws FORBIDDEN", async () => {
    fake.subject(SUBJECT, ORGANIZATION_ID).statements = [
      READ_REPORTS,
      { sid: "NoSecret", effect: "Deny", actions: ["ntscout:report:read"], resources: ["ntscout:report:secret"] },
    ];
    const auth = await verifier.authenticate(bearer(await fake.signAccessToken()));
    expect(auth.can("ntscout:report:read", "ntscout:report:42")).toMatchObject({
      allowed: true,
      reason: "explicit_allow",
    });
    expect(auth.can("ntscout:report:read", "ntscout:report:secret")).toMatchObject({
      allowed: false,
      reason: "explicit_deny",
    });
    expect(auth.can("ntscout:report:delete", "ntscout:report:42").allowed).toBe(false);
    expect(auth.can("ntscout:report:*", "ntscout:report:42").allowed).toBe(false);
    expect(() => auth.authorize("ntscout:report:read", "ntscout:report:42")).not.toThrow();
    expect(() => auth.authorize("ntscout:report:read", "ntscout:report:secret")).toThrow(NTAuthError);
  });

  test("conditions use the context returned by NTAuth and the configured environment", async () => {
    fake.subject(SUBJECT, ORGANIZATION_ID).statements = [
      {
        sid: "VerifiedAdminsInProduction",
        effect: "Allow",
        actions: ["ntscout:report:export"],
        resources: ["ntscout:report:*"],
        conditions: {
          Bool: { "user.email_verified": true },
          StringEquals: { "organization.role": ["owner", "admin"], "service.environment": "production" },
          StringLike: { "user.email": "*@example.test", "organization.slug": "ac*" },
        },
      },
    ];
    fake.subject(SUBJECT, ORGANIZATION_ID).role = "admin";
    const production = createNTAuthVerifier(verifierOptions(fake, { environment: "production" }));
    const staging = createNTAuthVerifier(verifierOptions(fake, { environment: "staging" }));
    const token = await fake.signAccessToken();

    const auth = await production.authenticate(bearer(token));
    expect(auth.conditionContext).toEqual({
      user: { id: SUBJECT, name: "Alice Martin", email: "alice@example.test", email_verified: true },
      organization: { id: ORGANIZATION_ID, slug: "acme", role: "admin" },
      service: { key: "ntscout", environment: "production" },
    });
    expect(auth.can("ntscout:report:export", "ntscout:report:42").allowed).toBe(true);
    expect((await staging.authenticate(bearer(token))).can("ntscout:report:export", "ntscout:report:42").allowed).toBe(
      false
    );
    expect((await verifier.authenticate(bearer(token))).can("ntscout:report:export", "ntscout:report:42").allowed).toBe(
      false
    );
  });

  test("NTAUTH-141: warns once, naming the statements, when policies use service.environment without the option", async () => {
    fake.subject(SUBJECT, ORGANIZATION_ID).statements = [
      READ_REPORTS,
      {
        sid: "NoExportOutsideProduction",
        effect: "Deny",
        actions: ["ntscout:report:export"],
        resources: ["ntscout:report:*"],
        conditions: { StringNotEquals: { "service.environment": "production" } },
      },
    ];
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const token = await fake.signAccessToken();
      const auth = await verifier.authenticate(bearer(token));
      // V2-17: the undecidable Deny applies.
      expect(auth.can("ntscout:report:export", "ntscout:report:42").reason).toBe("explicit_deny");
      await createNTAuthVerifier(verifierOptions(fake, { policyCacheTtlMs: 0 })).authenticate(bearer(token));
      expect(warn).toHaveBeenCalledTimes(2);
      await verifier.authenticate(bearer(token));
      await verifier.authenticate(bearer(await fake.signAccessToken()));
      expect(warn).toHaveBeenCalledTimes(2);
      const message = String(warn.mock.calls[0]?.[0]);
      expect(message).toContain('service "ntscout"');
      expect(message).toContain("NoExportOutsideProduction");
      expect(message).not.toContain("ReadReports");
      expect(message).toContain("environment option is not set");

      warn.mockClear();
      await createNTAuthVerifier(verifierOptions(fake, { environment: "production" })).authenticate(bearer(token));
      fake.subject(SUBJECT, ORGANIZATION_ID).statements = [READ_REPORTS];
      await createNTAuthVerifier(verifierOptions(fake)).authenticate(bearer(token));
      expect(warn).not.toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });

  test("cached policies are frozen: a handler cannot change what the next request sees", async () => {
    const auth = await verifier.authenticate(bearer(await fake.signAccessToken()));
    expect(Object.isFrozen(auth.policies.statements)).toBe(true);
    expect(Object.isFrozen(auth.policies.statements[0]?.actions)).toBe(true);
  });
});

describe("LRU", () => {
  test("the effective-policies cache holds at most 10 000 entries", () => {
    expect(POLICY_CACHE_MAX_ENTRIES).toBe(10_000);
  });

  test("evicts the least recently used entry", () => {
    const cache = new LruCache<string, number>(2);
    cache.set("a", 1);
    cache.set("b", 2);
    expect(cache.get("a")).toBe(1);
    cache.set("c", 3);
    expect(cache.get("b")).toBeUndefined();
    expect(cache.get("a")).toBe(1);
    expect(cache.get("c")).toBe(3);
    expect(cache.size).toBe(2);
  });

  test("stays bounded under many distinct keys", () => {
    const cache = new LruCache<number, number>(POLICY_CACHE_MAX_ENTRIES);
    for (let index = 0; index < POLICY_CACHE_MAX_ENTRIES + 500; index += 1) cache.set(index, index);
    expect(cache.size).toBe(POLICY_CACHE_MAX_ENTRIES);
    expect(cache.get(0)).toBeUndefined();
    expect(cache.get(POLICY_CACHE_MAX_ENTRIES + 499)).toBe(POLICY_CACHE_MAX_ENTRIES + 499);
  });

  test("refuses a non-positive bound", () => {
    expect(() => new LruCache(0)).toThrow(RangeError);
  });
});
