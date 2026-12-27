import { describe, expect, test } from "bun:test";
import { INVALID_POLICY_FIXTURES, NTSCOUT_TEST_CATALOG, VALID_POLICY_FIXTURES } from "../../fixtures/policies";
import {
  NTAUTH_ACCESS_TOKEN_CLAIMS,
  NTSCOUT_AUDIENCE,
  OAUTH_SCOPES,
  audienceForService,
  evaluatePolicy,
  filterOAuthScopes,
  parsePolicyDocument,
  validatePolicyDocument,
} from "@/index";

describe("shared policy corpus", () => {
  test.each(VALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture] as const))("valid: %s", (_name, fixture) => {
    expect(validatePolicyDocument(fixture.document)).toMatchObject({ ok: true });
  });

  test.each(INVALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture] as const))(
    "invalid: %s",
    (_name, fixture) => {
      const result = validatePolicyDocument(fixture.document);
      expect(result.ok).toBe(false);
      for (const issue of fixture.issues) expect(result.issues).toContainEqual(expect.objectContaining(issue));
    }
  );

  test("catalogue and service scope are enforced", () => {
    const outside = {
      version: "2026-01-01",
      statements: [{ effect: "Allow", actions: ["other:x:read"], resources: ["ntscout:report:*"] }],
    };
    expect(validatePolicyDocument(outside, { expectedService: "ntscout" }).issues).toContainEqual(
      expect.objectContaining({ code: "scope" })
    );
    const undeclared = {
      version: "2026-01-01",
      statements: [{ effect: "Allow", actions: ["ntscout:report:delete"], resources: ["ntscout:report:*"] }],
    };
    expect(
      validatePolicyDocument(undeclared, { ...NTSCOUT_TEST_CATALOG, expectedService: "ntscout" }).issues
    ).toContainEqual(expect.objectContaining({ code: "catalogue", path: "$.statements[0].actions[0]" }));
  });

  test("a parsed corpus document evaluates deny-first", () => {
    const document = parsePolicyDocument(VALID_POLICY_FIXTURES[1]?.document);
    const context = {};
    expect(
      evaluatePolicy({
        action: "ntscout:report:read",
        resource: "ntscout:report:42",
        context,
        statements: document.statements,
      }).allowed
    ).toBe(true);
    expect(
      evaluatePolicy({
        action: "ntscout:report:read",
        resource: "ntscout:report:archived",
        context,
        statements: document.statements,
      })
    ).toMatchObject({ allowed: false, reason: "explicit_deny", matchedDenyStatements: ["DenyArchived"] });
  });
});

describe("OAuth catalogue", () => {
  test("is closed and maps NTScout to its audience", () => {
    expect(OAUTH_SCOPES).toEqual(["openid", "profile", "email", "offline_access", "ntscout:access"]);
    expect(filterOAuthScopes(["openid", "admin", "ntscout:access"], ["openid", "ntscout:access"])).toEqual([
      "openid",
      "ntscout:access",
    ]);
    expect(audienceForService("ntscout")).toBe(NTSCOUT_AUDIENCE);
    expect(audienceForService("toString")).toBeUndefined();
  });

  test("SEC-19 access token claims carry no policies_etag", () => {
    expect(NTAUTH_ACCESS_TOKEN_CLAIMS).not.toContain("policies_etag" as never);
    expect(NTAUTH_ACCESS_TOKEN_CLAIMS).toContain("client_id");
  });
});
