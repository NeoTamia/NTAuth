import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { bootstrapPlatformAdmin, schema } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { fixtures } from "@neotamia/ntauth-test-utils";
import { hashPassword } from "better-auth/crypto";
import { assertSigningKeysDecryptable } from "@/auth/better-auth";
import { bootstrap } from "@/cli/bootstrap";
import { createRuntime } from "@/runtime";
import { testApiEnv } from "../../support/env";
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

describe("SEC-35 first signing key at bootstrap", () => {
  test("SEC-35 an empty database has exactly one jwks row after the bootstrap CLI, and a second run keeps it", async () => {
    const db = harness.runtime.connection.db;
    await resetDatabase(db);
    await db.delete(schema.jwks);
    const env = await testApiEnv();
    const input = { email: fixtures.email("first"), name: "First Admin", password: fixtures.password() };
    const first = await bootstrap(env, input);
    expect(first.created).toBe(true);
    const keys = await db.select({ id: schema.jwks.id }).from(schema.jwks);
    expect(keys.map(key => key.id)).toEqual([first.signingKeyId]);

    const second = await bootstrap(env, input);
    expect(second).toEqual({ created: false, userId: first.userId, signingKeyId: first.signingKeyId });
    expect(await db.select({ id: schema.jwks.id }).from(schema.jwks)).toHaveLength(1);
    // The key was encrypted like the API encrypts it: an API started with the same secrets reads it.
    const api = createRuntime(env);
    try {
      await assertSigningKeysDecryptable(api.auth, api.connection.db);
    } finally {
      await api.close();
    }
  });

  test("SEC-35 the bootstrap refuses a password outside 12 to 128 characters before touching the database", async () => {
    const env = await testApiEnv();
    await expect(
      bootstrap(env, { email: fixtures.email("short"), name: "Short", password: "x".repeat(11) })
    ).rejects.toThrow("The password must be 12 to 128 characters");
  });
});
