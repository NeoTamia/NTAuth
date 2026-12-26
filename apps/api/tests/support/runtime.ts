import { schema } from "@neotamia/ntauth-database";
import {
  insertTestUser,
  resetDatabase,
  testDatabaseUrl,
  type TestUserInput,
} from "@neotamia/ntauth-database/test-support";
import { runMigrations } from "@neotamia/ntauth-database";
import { createTestHttpClient, fixtures } from "@neotamia/ntauth-test-utils";
import { hashPassword } from "better-auth/crypto";
import { createRuntime, type Runtime, type RuntimeOverrides } from "@/runtime";
import { TEST_ORIGIN, testApiEnv } from "./env";

let migrated = false;

/** Same composition as production, on the test database (reset) and the test Redis. */
export async function createTestRuntime(
  options: { env?: Record<string, string | undefined>; overrides?: RuntimeOverrides; reset?: boolean } = {}
): Promise<Runtime> {
  if (!migrated) {
    await runMigrations(testDatabaseUrl());
    migrated = true;
  }
  const runtime = createRuntime(await testApiEnv(options.env), {
    peerAddress: () => "203.0.113.10",
    ...options.overrides,
  });
  if (options.reset !== false) await resetDatabase(runtime.connection.db);
  await runtime.redis.connect();
  await runtime.redis.send("FLUSHDB", []);
  return runtime;
}

export function browser(runtime: Runtime) {
  return createTestHttpClient(runtime.app, { baseUrl: TEST_ORIGIN });
}

/** A user with a Better Auth credential account, ready to sign in. */
export async function createUserWithPassword(runtime: Runtime, input: TestUserInput = {}) {
  const password = fixtures.password();
  const row = await insertTestUser(runtime.connection.db, input);
  await runtime.connection.db.insert(schema.account).values({
    id: `acc_${row.id}`,
    accountId: row.id,
    providerId: "credential",
    userId: row.id,
    password: await hashPassword(password),
  });
  return { ...row, password };
}

export async function signIn(runtime: Runtime, user: { email: string; password: string }) {
  const client = browser(runtime);
  const response = await client.post("/api/auth/sign-in/email", { email: user.email, password: user.password });
  if (response.status !== 200) throw new Error(`sign-in failed with ${response.status}`);
  return client;
}
