import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { bootstrapPlatformAdmin } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { fixtures } from "@neotamia/ntauth-test-utils";
import { hashPassword } from "better-auth/crypto";
import { signIn } from "../../support/runtime";
import { createIdentityHarness, type IdentityHarness } from "./helpers";

let harness: IdentityHarness;

beforeAll(async () => {
  harness = await createIdentityHarness();
  await resetDatabase(harness.runtime.connection.db);
});

afterAll(async () => {
  await harness.runtime.close();
});

describe("P1 platform bootstrap", () => {
  test("P1 the bootstrapped administrator signs in and is sent to MFA enrollment", async () => {
    const email = fixtures.email("admin");
    const password = fixtures.password();
    const result = await bootstrapPlatformAdmin(harness.runtime.connection.db, {
      email,
      name: "First Admin",
      passwordHash: await hashPassword(password),
    });
    expect(result.created).toBe(true);
    const client = await signIn(harness.runtime, { email, password });
    const me = await client.get<{ platformRoles: string[]; mfa: { state: string } }>("/api/v1/me");
    expect(me.body).toMatchObject({ platformRoles: ["platform_admin"], mfa: { state: "not_enrolled" } });
    const status = await client.get<{ required: boolean }>("/api/v1/mfa/status");
    expect(status.body.required).toBe(true);
    expect((await client.delete(`/api/v1/users/${result.userId}x/mfa`)).problem?.code).toBe("MFA_ENROLLMENT_REQUIRED");
  });
});
