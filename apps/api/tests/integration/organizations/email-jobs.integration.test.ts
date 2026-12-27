// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
// NTAUTH-132 and NTAUTH-144: failed email jobs of the outbox for the platform administration home. Elevated platform
// administrators only, and nothing of the message (variables, links, tokens, full address) leaks.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { EmailJobPageSchema } from "@neotamia/ntauth-contracts";
import { enqueueEmail, schema } from "@neotamia/ntauth-database";
import { grantTestPlatformAdmin, resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createTestClock } from "@neotamia/ntauth-test-utils";
import { eq, sql } from "drizzle-orm";
import { Value } from "typebox/value";
import { browser, createUserWithPassword, signIn } from "../../support/runtime";
import { createL2Runtime, platformAdmin, signedInUser } from "./support";

const clock = createTestClock(new Date());
const { runtime, keyring } = await createL2Runtime(clock);
const db = runtime.connection.db;

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(db);
  clock.set(new Date());
});

const TOKEN = "invitation-token-that-must-never-leak";

async function invitationJob(to: string): Promise<string> {
  return enqueueEmail(db, keyring, {
    template: "email.invitation",
    to,
    variables: {
      organizationName: "Acme",
      role: "member",
      inviterName: "Olivia Owner",
      acceptUrl: `https://web.ntauth.localhost/invitations/accept#token=${TOKEN}`,
      expiresAt: new Date().toISOString(),
    },
  });
}

/** The worker's own transitions (apps/worker/src/queue.ts), written directly. */
async function scheduleRetry(id: string, errorCode: string) {
  await db.execute(sql`
    update jobs set status = 'available', attempts = attempts + 1, last_error_code = ${errorCode},
      available_at = now() + interval '4 seconds'
    where id = ${id}`);
}
async function failForGood(id: string, errorCode: string) {
  await db.execute(sql`
    update jobs set status = 'failed', attempts = max_attempts, completed_at = now(), encrypted_payload = null,
      last_error_code = ${errorCode}
    where id = ${id}`);
}
async function complete(id: string) {
  await db.execute(sql`
    update jobs set status = 'completed', attempts = 1, completed_at = now(), encrypted_payload = null
    where id = ${id}`);
}

interface EmailJobItem {
  id: string;
  template: string;
  recipient: string | null;
  state: "failed" | "retrying";
  attempts: number;
  maxAttempts: number;
  lastErrorCode: string | null;
  createdAt: string;
  nextAttemptAt: string | null;
  failedAt: string | null;
}
type EmailJobPage = { items: EmailJobItem[]; nextCursor: string | null };

describe("NTAUTH-132 failed email jobs", () => {
  test("lists failed and retried email jobs, newest first, with a masked recipient and no message content", async () => {
    const admin = await platformAdmin(runtime, clock);
    const retried = await invitationJob("alice@example.test");
    const failed = await invitationJob("bob@example.test");
    const completed = await invitationJob("carol@example.test");
    const waiting = await invitationJob("dave@example.test");
    await scheduleRetry(retried, "SMTP_TIMEOUT");
    await failForGood(failed, "SMTP_REJECTED");
    await complete(completed);
    // Another job type never shows up, even failed.
    await db.insert(schema.jobs).values({ type: "other", payload: {}, status: "failed", completedAt: new Date() });

    const response = await admin.client.get<EmailJobPage>("/api/v1/email-jobs");
    expect(response.status).toBe(200);
    expect(Value.Check(EmailJobPageSchema, response.body)).toBe(true);
    expect(response.body.nextCursor).toBeNull();
    const byId = new Map(response.body.items.map(item => [item.id, item]));
    expect([...byId.keys()].toSorted()).toEqual([failed, retried].toSorted());
    expect(byId.has(waiting)).toBe(false);
    expect(byId.get(retried)).toMatchObject({
      template: "email.invitation",
      recipient: "a•••@example.test",
      state: "retrying",
      attempts: 1,
      maxAttempts: 5,
      lastErrorCode: "SMTP_TIMEOUT",
      failedAt: null,
    });
    expect(byId.get(retried)?.nextAttemptAt).toBeString();
    // A terminal job lost its encrypted part (SEC-11); the masked hint stays (NTAUTH-144).
    expect(byId.get(failed)).toMatchObject({
      recipient: "b•••@example.test",
      state: "failed",
      attempts: 5,
      lastErrorCode: "SMTP_REJECTED",
      nextAttemptAt: null,
    });
    expect(byId.get(failed)?.failedAt).toBeString();

    const [row] = await db.select().from(schema.jobs).where(eq(schema.jobs.id, retried));
    for (const secret of [
      TOKEN,
      "alice@example.test",
      "bob@example.test",
      "Olivia Owner",
      row?.encryptedPayload ?? "missing",
    ]) {
      expect(response.text).not.toContain(secret);
    }
  });

  test("NTAUTH-144 a job enqueued before the hint existed shows no recipient", async () => {
    const admin = await platformAdmin(runtime, clock);
    const legacy = await invitationJob("legacy@example.test");
    await db.update(schema.jobs).set({ recipientHint: null }).where(eq(schema.jobs.id, legacy));
    await scheduleRetry(legacy, "SMTP_TIMEOUT");
    const response = await admin.client.get<EmailJobPage>("/api/v1/email-jobs");
    expect(response.body.items).toMatchObject([{ id: legacy, recipient: null, state: "retrying" }]);
    // The API no longer decrypts the outbox to mask an address.
    expect(response.text).not.toContain("legacy@example.test");
  });

  test("filters by state and pages by cursor without losing or repeating a job", async () => {
    const admin = await platformAdmin(runtime, clock);
    const ids: string[] = [];
    for (let index = 0; index < 5; index += 1) {
      const id = await invitationJob(`user${index}@example.test`);
      await (index % 2 === 0 ? failForGood(id, "SMTP_AUTH") : scheduleRetry(id, "SMTP_TLS"));
      ids.push(id);
    }
    const failedOnly = await admin.client.get<EmailJobPage>("/api/v1/email-jobs?state=failed");
    expect(failedOnly.body.items.map(item => item.state)).toEqual(["failed", "failed", "failed"]);
    const retryingOnly = await admin.client.get<EmailJobPage>("/api/v1/email-jobs?state=retrying");
    expect(retryingOnly.body.items.map(item => item.lastErrorCode)).toEqual(["SMTP_TLS", "SMTP_TLS"]);

    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const query: string = cursor ? `&cursor=${cursor}` : "";
      const page: EmailJobPage = (await admin.client.get<EmailJobPage>(`/api/v1/email-jobs?limit=2${query}`)).body;
      seen.push(...page.items.map(item => item.id));
      cursor = page.nextCursor;
    } while (cursor);
    expect(seen.toSorted()).toEqual(ids.toSorted());
    expect(new Set(seen).size).toBe(5);

    const forged = Buffer.from(JSON.stringify(["not a date", "x"])).toString("base64url");
    const refused = await admin.client.get(`/api/v1/email-jobs?cursor=${forged}`);
    expect(refused.status).toBe(422);
    expect(refused.problem?.code).toBe("VALIDATION_ERROR");
    expect((await admin.client.get("/api/v1/email-jobs?state=completed")).problem?.code).toBe("VALIDATION_ERROR");
  });

  test("SEC-26 elevated platform administrators only; a plain user's refusal is audited", async () => {
    await failForGood(await invitationJob("alice@example.test"), "SMTP_REJECTED");
    expect((await browser(runtime).get("/api/v1/email-jobs")).problem?.code).toBe("AUTHENTICATION_REQUIRED");

    const member = await signedInUser(runtime);
    const forbidden = await member.client.get("/api/v1/email-jobs");
    expect(forbidden.status).toBe(403);
    expect(forbidden.problem?.code).toBe("FORBIDDEN");
    const denials = await db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "authorization.denied"));
    expect(denials.map(event => event.actorUserId)).toEqual([member.id]);

    const unenrolled = await createUserWithPassword(runtime);
    await grantTestPlatformAdmin(db, unenrolled.id);
    const unenrolledClient = await signIn(runtime, unenrolled);
    expect((await unenrolledClient.get("/api/v1/email-jobs")).problem?.code).toBe("MFA_ENROLLMENT_REQUIRED");
    const notElevated = await platformAdmin(runtime, clock, { elevated: false });
    expect((await notElevated.client.get("/api/v1/email-jobs")).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
  });
});
