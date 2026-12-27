// Shared policy corpus (spec 6.2, S4). Consumed by the permissions tests, the contracts parity test
// (`PolicyDocumentSchema` versus `validatePolicyDocument`) and the policy editor round-trip (L6).
// `layer` says which validator must reject an invalid document: "structure" means the TypeBox
// contract already rejects it, "semantic" means only @neotamia/permissions does.
import type { PolicyValidationIssue } from "../src/types";

export interface ValidPolicyFixture {
  name: string;
  document: unknown;
}

export interface InvalidPolicyFixture {
  name: string;
  layer: "structure" | "semantic";
  document: unknown;
  /** Issues `validatePolicyDocument` must report (at least these, matched on path and code). */
  issues: Pick<PolicyValidationIssue, "path" | "code">[];
}

const version = "2026-01-01";
const read = { effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] };

export const VALID_POLICY_FIXTURES: readonly ValidPolicyFixture[] = [
  { name: "single allow", document: { version, statements: [read] } },
  {
    name: "allow and deny with sids",
    document: {
      version,
      statements: [
        { sid: "ReadReports", ...read },
        {
          sid: "DenyArchived",
          effect: "Deny",
          actions: ["ntscout:report:read"],
          resources: ["ntscout:report:archived"],
        },
      ],
    },
  },
  {
    name: "every condition operator",
    document: {
      version,
      statements: [
        {
          ...read,
          conditions: {
            StringEquals: { "organization.role": ["owner", "admin"] },
            StringNotEquals: { "user.email": "blocked@example.test" },
            StringLike: { "user.email": "*@example.test", "organization.slug": "acme-?" },
            Bool: { "user.email_verified": true },
          },
        },
      ],
    },
  },
  {
    name: "service wildcard action and nested resource",
    document: {
      version,
      statements: [{ effect: "Allow", actions: ["ntscout:*"], resources: ["ntscout:report:2026/q1.pdf"] }],
    },
  },
  {
    name: "environment condition",
    document: {
      version,
      statements: [{ ...read, conditions: { StringEquals: { "service.environment": "production" } } }],
    },
  },
];

export const INVALID_POLICY_FIXTURES: readonly InvalidPolicyFixture[] = [
  {
    name: "wrong version",
    layer: "structure",
    document: { version: "2012-10-17", statements: [read] },
    issues: [{ path: "$.version", code: "format" }],
  },
  {
    name: "no statements",
    layer: "structure",
    document: { version, statements: [] },
    issues: [{ path: "$.statements", code: "required" }],
  },
  {
    name: "unknown document field",
    layer: "structure",
    document: { version, statements: [read], Id: "x" },
    issues: [{ path: "$.Id", code: "unknown" }],
  },
  {
    name: "unknown statement field",
    layer: "structure",
    document: { version, statements: [{ ...read, Principal: "*" }] },
    issues: [{ path: "$.statements[0].Principal", code: "unknown" }],
  },
  {
    name: "bad effect",
    layer: "structure",
    document: { version, statements: [{ ...read, effect: "allow" }] },
    issues: [{ path: "$.statements[0].effect", code: "format" }],
  },
  {
    name: "empty actions",
    layer: "structure",
    document: { version, statements: [{ ...read, actions: [] }] },
    issues: [{ path: "$.statements[0].actions", code: "required" }],
  },
  {
    name: "unsupported operator",
    layer: "structure",
    document: { version, statements: [{ ...read, conditions: { IpAddress: { "user.id": "x" } } }] },
    issues: [{ path: "$.statements[0].conditions.IpAddress", code: "unknown" }],
  },
  {
    name: "bad sid",
    layer: "structure",
    document: { version, statements: [{ ...read, sid: "has space" }] },
    issues: [{ path: "$.statements[0].sid", code: "format" }],
  },
  {
    name: "wildcard in the middle",
    layer: "semantic",
    document: { version, statements: [{ ...read, actions: ["ntscout:*:read"] }] },
    issues: [{ path: "$.statements[0].actions[0]", code: "format" }],
  },
  {
    name: "bare wildcard",
    layer: "semantic",
    document: { version, statements: [{ ...read, resources: ["*"] }] },
    issues: [{ path: "$.statements[0].resources[0]", code: "format" }],
  },
  {
    name: "uppercase action",
    layer: "semantic",
    document: { version, statements: [{ ...read, actions: ["ntscout:Report:read"] }] },
    issues: [{ path: "$.statements[0].actions[0]", code: "format" }],
  },
  {
    name: "duplicate action",
    layer: "semantic",
    document: { version, statements: [{ ...read, actions: ["ntscout:report:read", "ntscout:report:read"] }] },
    issues: [{ path: "$.statements[0].actions[1]", code: "duplicate" }],
  },
  {
    name: "duplicate sid",
    layer: "semantic",
    document: {
      version,
      statements: [
        { sid: "A", ...read },
        { sid: "A", ...read },
      ],
    },
    issues: [{ path: "$.statements[1].sid", code: "duplicate" }],
  },
  {
    name: "undeclared condition variable",
    layer: "semantic",
    document: { version, statements: [{ ...read, conditions: { StringEquals: { "request.ip": "x" } } }] },
    issues: [{ path: "$.statements[0].conditions.StringEquals.request.ip", code: "format" }],
  },
  {
    name: "Bool on a string variable",
    layer: "semantic",
    document: { version, statements: [{ ...read, conditions: { Bool: { "user.email": true } } }] },
    issues: [{ path: "$.statements[0].conditions.Bool.user.email", code: "type" }],
  },
  {
    name: "string operator with a boolean",
    layer: "semantic",
    document: { version, statements: [{ ...read, conditions: { StringEquals: { "user.id": true } } }] },
    issues: [{ path: "$.statements[0].conditions.StringEquals.user.id", code: "type" }],
  },
  {
    name: "duplicate condition values",
    layer: "semantic",
    document: { version, statements: [{ ...read, conditions: { StringEquals: { "user.id": ["a", "a"] } } }] },
    issues: [{ path: "$.statements[0].conditions.StringEquals.user.id", code: "duplicate" }],
  },
];

/** Catalogue used with `expectedService: "ntscout"` to check catalogue and scope issues. */
export const NTSCOUT_TEST_CATALOG = {
  actions: new Set(["ntscout:report:read", "ntscout:report:write"]),
  resources: new Set(["ntscout:report:*", "ntscout:report:archived"]),
};
