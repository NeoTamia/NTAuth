import { describe, expect, test } from "bun:test";
import { generationKeysOf } from "@/iam/cache";
import { matchesIfNoneMatch } from "@/iam/etag";

describe("effective-policy cache keys", () => {
  test("scope and policy invalidations bump the scope; group and member ones the organization", () => {
    const org = "0b6a2c1e-6c4f-4d7a-9f1e-1c2b3a4d5e6f";
    expect(
      generationKeysOf([
        { kind: "scope", organizationId: org, service: "ntscout" },
        { kind: "policy", organizationId: org, service: "ntscout", policyId: "p" },
        { kind: "group", organizationId: org, groupId: "g" },
        { kind: "member", organizationId: org, userId: "u" },
      ])
    ).toEqual([`ntauth:iam:gen:org:${org}`, `ntauth:iam:gen:scope:${org}:ntscout`]);
    expect(generationKeysOf([])).toEqual([]);
  });
});

describe("If-None-Match", () => {
  const etag = `"${"a".repeat(64)}"`;
  test("strong, weak, lists and the wildcard match; anything else does not", () => {
    expect(matchesIfNoneMatch(etag, etag)).toBe(true);
    expect(matchesIfNoneMatch(`W/${etag}`, etag)).toBe(true);
    expect(matchesIfNoneMatch(`"x", ${etag}`, etag)).toBe(true);
    expect(matchesIfNoneMatch("*", etag)).toBe(true);
    expect(matchesIfNoneMatch(null, etag)).toBe(false);
    expect(matchesIfNoneMatch('"x"', etag)).toBe(false);
    expect(matchesIfNoneMatch("a".repeat(64), etag)).toBe(false);
  });
});
