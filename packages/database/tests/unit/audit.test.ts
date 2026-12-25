import { describe, expect, test } from "bun:test";
import { AUDIT_ACTIONS, sanitizeAuditMetadata } from "@/audit";

describe("SEC-27 audit metadata", () => {
  test("SEC-27 keeps allowlisted scalar keys only", () => {
    const metadata = sanitizeAuditMetadata("invitation.created", {
      role: "member",
      token: "secret-token",
      email: "alice@example.test",
      invitationId: "x",
      nested: { a: 1 } as unknown as string,
    });
    expect(metadata).toEqual({ role: "member", invitationId: "x" });
  });

  test("SEC-06 bounds client-supplied values so the row always fits", () => {
    const metadata = sanitizeAuditMetadata("oauth.authorize", {
      error: "x".repeat(10_000),
      prompt: "y".repeat(10_000),
    });
    expect(JSON.stringify(metadata).length).toBeLessThanOrEqual(3_000);
    expect(String(metadata.error).length).toBeLessThanOrEqual(256);
  });

  test("every action name matches the database check", () => {
    for (const action of Object.keys(AUDIT_ACTIONS)) expect(action).toMatch(/^[a-z][a-z0-9_.-]*$/);
  });

  test("P7 step 12 actions are declared", () => {
    for (const action of [
      "invitation.created",
      "invitation.accepted",
      "service_grant.created",
      "iam.policy.created",
      "iam.policy.attached",
      "oauth.authorize",
      "oauth.organization_selected",
      "oauth.consent.granted",
      "oauth.token.issued",
      "oauth.token.refreshed",
      "oauth.refresh.replay_detected",
      "service_grant.revoked",
      "oauth.logout",
    ]) {
      expect(Object.hasOwn(AUDIT_ACTIONS, action)).toBe(true);
    }
  });
});
