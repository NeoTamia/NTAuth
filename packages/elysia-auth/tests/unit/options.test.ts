import { afterEach, describe, expect, test } from "bun:test";
import { NTAuthConfigurationError, createNTAuthVerifier, type NTAuthOptions } from "@/index";
import { resolveOptions } from "@/options";

const base: NTAuthOptions = {
  baseUrl: "https://auth.example.test",
  audience: "urn:neotamia:service:ntscout",
  service: "ntscout",
};

describe("options", () => {
  test("derives the issuer and the URLs from the origin only", () => {
    const options = resolveOptions({ ...base, baseUrl: "https://auth.example.test/" });
    expect(options.issuer).toBe("https://auth.example.test/api/auth");
    expect(options.jwksUri.href).toBe("https://auth.example.test/api/auth/jwks");
    expect(options.effectivePoliciesUrl.href).toBe("https://auth.example.test/api/v1/iam/effective-policies");
    expect(options).toMatchObject({ policyCacheTtlMs: 5_000, clockToleranceSeconds: 5, timeoutMs: 2_000 });
  });

  test("an explicit issuer is kept exactly and never used for a URL", () => {
    const options = resolveOptions({ ...base, issuer: "https://login.example.test/api/auth" });
    expect(options.issuer).toBe("https://login.example.test/api/auth");
    expect(options.jwksUri.origin).toBe("https://auth.example.test");
  });

  test("F2 regression: a baseUrl with the issuer path is refused instead of building /api/auth/api/auth", () => {
    expect(() => resolveOptions({ ...base, baseUrl: "https://auth.example.test/api/auth" })).toThrow(
      NTAuthConfigurationError
    );
  });

  test.each([
    ["baseUrl over http", { baseUrl: "http://auth.example.test" }],
    ["baseUrl with a query", { baseUrl: "https://auth.example.test?x=1" }],
    ["baseUrl with credentials", { baseUrl: "https://user:pass@auth.example.test" }],
    ["a relative baseUrl", { baseUrl: "/auth" }],
    ["jwksUri over http", { jwksUri: "http://auth.example.test/api/auth/jwks" }],
    ["effectivePoliciesUrl with a query", { effectivePoliciesUrl: "https://auth.example.test/p?service=x" }],
    ["an empty audience", { audience: "" }],
    ["an invalid service key", { service: "NTScout" }],
    ["an issuer with spaces", { issuer: " https://auth.example.test/api/auth" }],
    ["policyCacheTtlMs above 30 s", { policyCacheTtlMs: 30_001 }],
    ["a negative policyCacheTtlMs", { policyCacheTtlMs: -1 }],
    ["a clock tolerance above 60 s", { clockToleranceSeconds: 61 }],
    ["a zero timeout", { timeoutMs: 0 }],
    ["a scope with a space", { requiredScopes: ["ntscout:access email"] }],
    ["a JWKS without keys", { jwks: {} }],
  ])("refuses %s at construction", (_label, change) => {
    expect(() => createNTAuthVerifier({ ...base, ...change } as NTAuthOptions)).toThrow(NTAuthConfigurationError);
  });

  test("http is accepted on loopback hosts for local development", () => {
    for (const baseUrl of ["http://localhost:3000", "http://127.0.0.1:58180", "http://web.ntauth.localhost"]) {
      expect(() => resolveOptions({ ...base, baseUrl })).not.toThrow();
    }
  });
});

describe("NTAUTH-141 environment option", () => {
  const nodeEnv = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = nodeEnv;
  });

  test("production refuses to start without environment, since a Deny on it would always apply", () => {
    process.env.NODE_ENV = "production";
    expect(() => createNTAuthVerifier(base)).toThrow(/environment is required in production/);
    expect(resolveOptions({ ...base, environment: "production" }).environment).toBe("production");
  });

  test("outside production the option stays optional", () => {
    process.env.NODE_ENV = "development";
    expect(resolveOptions(base).environment).toBeUndefined();
  });

  test("an empty or padded environment is refused", () => {
    expect(() => resolveOptions({ ...base, environment: "" })).toThrow(NTAuthConfigurationError);
    expect(() => resolveOptions({ ...base, environment: " staging" })).toThrow(NTAuthConfigurationError);
  });
});
