// Shared setup of the lot L1 integration tests: a runtime on a controllable clock, one peer IP per
// test (so per-IP limits of one test never leak into the next) and MFA enrollment helpers.
import { schema } from "@neotamia/ntauth-database";
import { grantTestPlatformAdmin } from "@neotamia/ntauth-database/test-support";
import { createTestClock, generateTotp, type TestClock } from "@neotamia/ntauth-test-utils";
import { and, eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { createTestRuntime, createUserWithPassword, signIn } from "../../support/runtime";

export interface IdentityHarness {
  runtime: Runtime;
  clock: TestClock;
  /** Gives the next requests a fresh peer IP. */
  newPeer(): string;
}

let peerSequence = 0;

export async function createIdentityHarness(env: Record<string, string | undefined> = {}): Promise<IdentityHarness> {
  const clock = createTestClock(new Date());
  let peer = "198.18.0.1";
  const runtime = await createTestRuntime({ env, overrides: { clock, peerAddress: () => peer } });
  return {
    runtime,
    clock,
    newPeer() {
      peerSequence += 1;
      peer = `198.18.${Math.floor(peerSequence / 250) % 250}.${(peerSequence % 250) + 1}`;
      return peer;
    },
  };
}

export type Client = Awaited<ReturnType<typeof signIn>>;
export type TestUser = Awaited<ReturnType<typeof createUserWithPassword>>;

export async function createAdmin(runtime: Runtime): Promise<TestUser> {
  const admin = await createUserWithPassword(runtime);
  await grantTestPlatformAdmin(runtime.connection.db, admin.id);
  return admin;
}

/** Starts and confirms an enrollment through the API; returns the plain secret. */
export async function enroll(harness: IdentityHarness, client: Client, password: string): Promise<string> {
  const started = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password });
  if (started.status !== 201) throw new Error(`enrollment start failed with ${started.status}`);
  const verified = await client.post("/api/v1/mfa/enrollment/verify", {
    code: generateTotp(started.body.secret, harness.clock.now()),
  });
  if (verified.status !== 200) throw new Error(`enrollment verify failed with ${verified.status}`);
  return started.body.secret;
}

/** Moves to the next TOTP step, so the next code is not a replay of the last consumed one. */
export function nextStep(clock: TestClock): void {
  clock.advance(30_000);
}

export const challenge = (client: Client, code: string) =>
  client.post<{ elevatedUntil: string }>("/api/v1/mfa/challenge", { code });

export function auditEvents(runtime: Runtime, action: string, outcome?: "success" | "denied" | "failure") {
  const conditions = [eq(schema.auditEvents.action, action)];
  if (outcome) conditions.push(eq(schema.auditEvents.outcome, outcome));
  return runtime.connection.db
    .select()
    .from(schema.auditEvents)
    .where(and(...conditions));
}

export async function enrollmentRow(runtime: Runtime, userId: string) {
  const [row] = await runtime.connection.db
    .select()
    .from(schema.mfaEnrollments)
    .where(eq(schema.mfaEnrollments.userId, userId));
  return row;
}

export async function emailJobs(runtime: Runtime, template: string) {
  const rows = await runtime.connection.db.select().from(schema.jobs);
  return rows.filter(row => row.payload.template === template);
}

/** A code for `secret` that is neither the current nor the previous step's code. */
export function wrongCode(secret: string, at: Date): string {
  const valid = new Set([generateTotp(secret, at), generateTotp(secret, at.getTime() - 30_000)]);
  for (let candidate = 0; ; candidate += 1) {
    const code = String(candidate).padStart(6, "0");
    if (!valid.has(code)) return code;
  }
}
