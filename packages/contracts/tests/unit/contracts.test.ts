import { describe, expect, test } from "bun:test";
import type { TSchema } from "typebox";
import { Value } from "typebox/value";
import * as contracts from "@/index";
import {
  AcceptInvitationSchema,
  AccessTokenClaimsSchema,
  ApiProblemSchema,
  AuditQuerySchema,
  CreateOAuthClientSchema,
  DateTimeSchema,
  EffectivePoliciesSchema,
  MeSchema,
  MemberQuerySchema,
  PROBLEMS,
  PROBLEM_CODES,
  PasswordSchema,
  PolicyDocumentSchema,
  PrincipalSchema,
  UpdateMemberSchema,
  UpdateOAuthClientSchema,
  UserDetailSchema,
  UserIdSchema,
  UuidSchema,
  problemType,
} from "@/index";

const uuid = "89a26784-421d-4ad2-8072-3a926109de8e";
const at = "2026-12-25T10:00:00.000Z";

describe("common schemas", () => {
  test("uuid, user ID, password and date-time rules", () => {
    expect(Value.Check(UuidSchema, uuid)).toBe(true);
    expect(Value.Check(UuidSchema, "not-a-uuid")).toBe(false);
    expect(Value.Check(UserIdSchema, "aZ09_-x")).toBe(true);
    expect(Value.Check(UserIdSchema, "../etc")).toBe(false);
    expect(Value.Check(PasswordSchema, "x".repeat(11))).toBe(false);
    expect(Value.Check(PasswordSchema, "x".repeat(129))).toBe(false);
    expect(Value.Check(PasswordSchema, "x".repeat(12))).toBe(true);
  });

  test("DateTimeSchema is an ISO string on the wire and a Date in code", () => {
    const decoded = Value.Decode(DateTimeSchema, at);
    expect(decoded).toBeInstanceOf(Date);
    expect(Value.Encode(DateTimeSchema, new Date(at))).toBe(at);
    expect(Value.Check(DateTimeSchema, "yesterday")).toBe(false);
    expect(Value.Check(DateTimeSchema, "1700000000")).toBe(false);
  });

  test("merged objects stay closed and keep optional members", () => {
    expect(Value.Check(MemberQuerySchema, { limit: 10, role: "owner" })).toBe(true);
    expect(Value.Check(MemberQuerySchema, {})).toBe(true);
    expect(Value.Check(MemberQuerySchema, { limit: 101 })).toBe(false);
    expect(Value.Check(MemberQuerySchema, { extra: true })).toBe(false);
  });
});

describe("problem catalogue", () => {
  test("every code is SCREAMING_SNAKE_CASE with a status and a title", () => {
    for (const code of PROBLEM_CODES) {
      expect(code).toMatch(/^[A-Z][A-Z0-9_]*$/);
      expect(PROBLEMS[code].status).toBeGreaterThanOrEqual(400);
      expect(PROBLEMS[code].title.length).toBeGreaterThan(0);
    }
    expect(PROBLEMS.MFA_ENROLLMENT_REQUIRED.status).toBe(428);
    expect(PROBLEMS.MFA_LOCKED.status).toBe(429);
    expect(PROBLEMS.PAYLOAD_TOO_LARGE.status).toBe(413);
    expect(problemType("MFA_CHALLENGE_REQUIRED")).toBe("mfa-challenge-required");
  });

  test("a problem document requires a server request ID and validates issues", () => {
    const problem = { type: "not-found", code: "NOT_FOUND", title: "Not found", status: 404, requestId: uuid };
    expect(Value.Check(ApiProblemSchema, problem)).toBe(true);
    expect(Value.Check(ApiProblemSchema, { ...problem, requestId: "client-chosen" })).toBe(false);
    expect(Value.Check(ApiProblemSchema, { ...problem, code: "not-found" })).toBe(false);
    expect(Value.Check(ApiProblemSchema, { ...problem, extension: 1 })).toBe(true);
    expect(
      Value.Check(ApiProblemSchema, {
        ...problem,
        issues: [{ path: "/name", code: "minLength", message: "too short" }],
      })
    ).toBe(true);
  });
});

describe("lot contracts", () => {
  test("identity: the current user", () => {
    const me = {
      id: "user_1",
      email: "alice@example.test",
      name: "Alice",
      platformRoles: ["platform_admin"],
      memberships: [
        { organizationId: uuid, organizationName: "Acme", organizationSlug: "acme", role: "owner", status: "active" },
      ],
      mfa: { state: "verified", enrolledAt: at, elevatedUntil: at, lockedUntil: null },
      serviceOwnerOf: ["ntscout"],
    };
    expect(Value.Check(MeSchema, me)).toBe(true);
    expect(Value.Check(MeSchema, { ...me, mfa: { ...me.mfa, secret: "x" } })).toBe(false);
  });

  test("organizations: member updates and invitations", () => {
    expect(Value.Check(UpdateMemberSchema, {})).toBe(false);
    expect(Value.Check(UpdateMemberSchema, { status: "removed" })).toBe(false);
    expect(Value.Check(UpdateMemberSchema, { role: "admin" })).toBe(true);
    const token = "a".repeat(43);
    expect(Value.Check(AcceptInvitationSchema, { token })).toBe(true);
    expect(Value.Check(AcceptInvitationSchema, { token: "short" })).toBe(false);
  });

  test("users: detail extends the summary", () => {
    const detail = {
      id: "user_1",
      email: "alice@example.test",
      name: "Alice",
      status: "active",
      platformRoles: [],
      mfaState: "not_enrolled",
      organizationCount: 0,
      createdAt: at,
      memberships: [],
      activeSessionCount: 1,
      statusChangedAt: null,
    };
    expect(Value.Check(UserDetailSchema, detail)).toBe(true);
    expect(Value.Check(UserDetailSchema, { ...detail, password: "x" })).toBe(false);
  });

  test("iam: policy documents and principals", () => {
    const document = {
      version: "2026-01-01",
      statements: [
        {
          sid: "Read",
          effect: "Allow",
          actions: ["ntscout:report:read"],
          resources: ["ntscout:report:*"],
          conditions: {
            StringEquals: { "organization.role": ["owner", "admin"] },
            Bool: { "user.email_verified": true },
          },
        },
      ],
    };
    expect(Value.Check(PolicyDocumentSchema, document)).toBe(true);
    expect(Value.Check(PolicyDocumentSchema, { ...document, version: "2012-10-17" })).toBe(false);
    expect(Value.Check(PolicyDocumentSchema, { ...document, statements: [] })).toBe(false);
    expect(Value.Check(PrincipalSchema, { type: "role", role: "member" })).toBe(true);
    expect(Value.Check(PrincipalSchema, { type: "role", role: "member", userId: "u" })).toBe(false);
  });

  test("iam: effective policies carry the condition context", () => {
    const value = {
      etag: `"${"a".repeat(64)}"`,
      organizationId: uuid,
      service: "ntscout",
      subjectUserId: "user_1",
      policies: [],
      statements: [],
      conditionContext: {
        user: { id: "user_1", name: "Alice", email: "alice@example.test", email_verified: true },
        organization: { id: uuid, slug: "acme", role: "member" },
        service: { key: "ntscout" },
      },
    };
    expect(Value.Check(EffectivePoliciesSchema, value)).toBe(true);
    expect(Value.Check(EffectivePoliciesSchema, { ...value, etag: 'W/"x"' })).toBe(false);
  });

  test("oauth: clients and access token claims", () => {
    const client = {
      clientId: "ntscout",
      name: "NTScout",
      type: "public",
      service: "ntscout",
      redirectUris: ["https://ntscout.example.test/callback"],
      scopes: ["openid", "ntscout:access"],
    };
    expect(Value.Check(CreateOAuthClientSchema, client)).toBe(true);
    expect(Value.Check(CreateOAuthClientSchema, { ...client, scopes: ["admin"] })).toBe(false);
    expect(Value.Check(UpdateOAuthClientSchema, {})).toBe(false);
    expect(Value.Check(UpdateOAuthClientSchema, { clientId: "other" })).toBe(false);
    expect(Value.Check(UpdateOAuthClientSchema, { disabled: true })).toBe(true);
    const claims = {
      iss: "https://auth.example.test/api/auth",
      sub: "user_1",
      aud: ["urn:neotamia:service:ntscout", "https://auth.example.test/api/auth/oauth2/userinfo"],
      azp: "ntscout",
      client_id: "ntscout",
      exp: 1_800_000_900,
      iat: 1_800_000_000,
      sid: "session_1",
      jti: "a".repeat(32),
      organization_id: uuid,
      service: "ntscout",
      scope: "openid ntscout:access",
    };
    expect(Value.Check(AccessTokenClaimsSchema, claims)).toBe(true);
    expect(Value.Check(AccessTokenClaimsSchema, { ...claims, policies_etag: "x" })).toBe(false);
  });

  test("audit: query filters", () => {
    expect(Value.Check(AuditQuerySchema, { action: "iam.policy.*", outcome: "denied", from: at })).toBe(true);
    expect(Value.Check(AuditQuerySchema, { action: "DROP TABLE" })).toBe(false);
  });
});

// Walks every exported schema: closed objects everywhere except the problem document and
// record-shaped maps, bounded strings where they carry free text are checked by review.
function walk(schema: unknown, path: string, open: string[]): void {
  if (!schema || typeof schema !== "object") return;
  const node = schema as Record<string, unknown>;
  if (node.type === "object" && node.properties && node.additionalProperties !== false) open.push(path);
  for (const [key, child] of Object.entries(node)) {
    if (key === "properties" && child && typeof child === "object") {
      for (const [name, property] of Object.entries(child)) walk(property, `${path}.${name}`, open);
    } else if (typeof child === "object") walk(child, `${path}.${key}`, open);
  }
}

describe("contract hygiene (spec 3.1)", () => {
  test("every object schema is closed except ApiProblemSchema", () => {
    const open: string[] = [];
    for (const [name, value] of Object.entries(contracts)) {
      if (name === "ApiProblemSchema" || typeof value !== "object" || value === null) continue;
      walk(value as TSchema, name, open);
    }
    expect(open).toEqual([]);
  });
});
