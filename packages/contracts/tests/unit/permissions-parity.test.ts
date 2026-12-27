import { describe, expect, test } from "bun:test";
import { NTAUTH_ACCESS_TOKEN_CLAIMS, OAUTH_SCOPES, validatePolicyDocument } from "@neotamia/permissions";
import { INVALID_POLICY_FIXTURES, VALID_POLICY_FIXTURES } from "@neotamia/permissions/fixtures";
import { Value } from "typebox/value";
import { AccessTokenClaimsSchema, OAuthScopeSchema, PolicyDocumentSchema } from "@/index";

// The published @neotamia/permissions package cannot import the private contracts, so their
// agreement is checked here on the shared corpus (spec 2.2 and 3.2).
describe("PolicyDocumentSchema and @neotamia/permissions agree", () => {
  test.each(VALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture.document] as const))(
    "both accept: %s",
    (_name, document) => {
      expect(Value.Check(PolicyDocumentSchema, document)).toBe(true);
      expect(validatePolicyDocument(document).ok).toBe(true);
    }
  );

  test.each(INVALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture] as const))(
    "rejects: %s",
    (_name, fixture) => {
      expect(validatePolicyDocument(fixture.document).ok).toBe(false);
      // Structural defects are caught by the contract already; semantic ones only by permissions.
      expect(Value.Check(PolicyDocumentSchema, fixture.document)).toBe(fixture.layer === "semantic");
    }
  );

  test("access token claims and scope catalogue match", () => {
    expect(Object.keys(AccessTokenClaimsSchema.properties).toSorted()).toEqual(
      [...NTAUTH_ACCESS_TOKEN_CLAIMS].toSorted()
    );
    const literals = OAuthScopeSchema.anyOf.map(member => member.const);
    expect(literals.toSorted()).toEqual([...OAUTH_SCOPES].toSorted());
  });
});
