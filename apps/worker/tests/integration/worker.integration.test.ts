// oxlint-disable eslint/no-await-in-loop -- jobs are processed one after another on purpose.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { createKeyring, enqueueEmail, generateKeyEntry, recordAudit, schema } from "@neotamia/ntauth-database";
import { createTestDatabase, insertTestUser, resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createMemoryLogger, MetricsRegistry } from "@neotamia/ntauth-observability";
import { eq, sql } from "drizzle-orm";
import { createEmailHandler, type Mailer, type OutgoingEmail } from "@/email";
import { createSmtpMailer } from "@/mailer";
import { reencryptBatch, runPurges } from "@/maintenance";
import { createProcessor } from "@/processor";
import { createJobQueue } from "@/queue";

const { client, db } = await createTestDatabase();
const v1 = generateKeyEntry(1);
const keyring = createKeyring(v1);
const { jobs, auditEvents } = schema;

const mailpit = process.env.MAILPIT_API_URL ?? "http://127.0.0.1:8025";
const mailpitUp = await fetch(`${mailpit}/api/v1/info`)
  .then(response => response.ok)
  .catch(() => false);

afterAll(async () => {
  await client.end();
});

beforeEach(async () => {
  await resetDatabase(db);
});

function processorWith(mailer: Mailer, logger = createMemoryLogger("worker")) {
  return createProcessor({
    queue: createJobQueue(db, 60_000),
    handlers: { email: createEmailHandler({ keyring, mailer, messageIdDomain: "ntauth.test" }) },
    workerId: "worker-test",
    pollIntervalMs: 10,
    logger,
    metrics: new MetricsRegistry(),
  });
}

const invitation = (to = "alice@example.test") => ({
  template: "email.invitation" as const,
  to,
  variables: {
    organizationName: "Acme",
    role: "member" as const,
    inviterName: "Bob",
    acceptUrl: `https://auth.example.test/invitations/accept#token=${"t".repeat(43)}`,
    expiresAt: new Date().toISOString(),
  },
});

async function jobRow(id: string) {
  const [row] = await db.select().from(jobs).where(eq(jobs.id, id));
  if (!row) throw new Error("job not found");
  return row;
}

describe("SEC-11 outbox delivery", () => {
  test("SEC-11 a delivered job is completed and loses its encrypted payload", async () => {
    const sent: OutgoingEmail[] = [];
    const id = await enqueueEmail(db, keyring, invitation());
    expect(await processorWith({ send: async message => void sent.push(message) }).runOnce()).toBe(true);
    const row = await jobRow(id);
    expect(row.status).toBe("completed");
    expect(row.encryptedPayload).toBeNull();
    expect(row.completedAt).not.toBeNull();
    expect(sent[0]?.to).toBe("alice@example.test");
    expect(sent[0]?.messageId).toBe(`<${id}@ntauth.test>`);
    expect(sent[0]?.text).toContain("#token=");
  });

  test("SEC-11 an unknown template fails at once, without payload", async () => {
    const [row] = await db
      .insert(jobs)
      .values({
        type: "email",
        payload: { template: "email.unknown", locale: "fr" },
        encryptedPayload: keyring.encrypt("outbox", "{}"),
      })
      .returning();
    await processorWith({ send: async () => {} }).runOnce();
    expect(await jobRow(row!.id)).toMatchObject({
      status: "failed",
      encryptedPayload: null,
      lastErrorCode: "TEMPLATE_UNKNOWN",
    });
  });

  test("SEC-28 SMTP down: bounded retries, stable error code, then a definitive failure without payload", async () => {
    const logger = createMemoryLogger("worker");
    const deadSmtp = createSmtpMailer({
      host: "127.0.0.1",
      port: 1,
      secure: false,
      allowInsecure: true,
      from: "NTAuth <no-reply@example.test>",
    });
    const id = await enqueueEmail(db, keyring, { ...invitation(), maxAttempts: 3 });
    const processor = processorWith(deadSmtp, logger);
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      expect(await processor.runOnce()).toBe(true);
      const row = await jobRow(id);
      expect(row.attempts).toBe(attempt);
      expect(row.lastErrorCode).toBe("SMTP_CONNECTION");
      if (attempt < 3) {
        expect(row.status).toBe("available");
        expect(row.availableAt.getTime()).toBeGreaterThan(Date.now());
        expect(row.encryptedPayload).not.toBeNull();
        // Not claimable before its backoff ends.
        expect(await processor.runOnce()).toBe(false);
        await db
          .update(jobs)
          .set({ availableAt: new Date(Date.now() - 1000) })
          .where(eq(jobs.id, id));
      }
    }
    expect(await jobRow(id)).toMatchObject({ status: "failed", encryptedPayload: null });
    expect(JSON.stringify(logger.lines())).not.toContain("alice@example.test");
  });

  test.skipIf(!mailpitUp)("SEC-28 once SMTP is back the email reaches the shared Mailpit", async () => {
    const to = `worker-${crypto.randomUUID().slice(0, 8)}@example.test`;
    const id = await enqueueEmail(db, keyring, invitation(to));
    const dead = createSmtpMailer({
      host: "127.0.0.1",
      port: 1,
      secure: false,
      allowInsecure: true,
      from: "NTAuth <no-reply@example.test>",
    });
    await processorWith(dead).runOnce();
    await db
      .update(jobs)
      .set({ availableAt: new Date(Date.now() - 1000) })
      .where(eq(jobs.id, id));
    const smtp = createSmtpMailer({
      host: process.env.SMTP_HOST ?? "127.0.0.1",
      port: Number(process.env.SMTP_PORT ?? 1025),
      secure: false,
      allowInsecure: true,
      from: "NTAuth <no-reply@example.test>",
    });
    await processorWith(smtp).runOnce();
    expect(await jobRow(id)).toMatchObject({ status: "completed", attempts: 2 });
    const search = (await (await fetch(`${mailpit}/api/v1/search?query=${encodeURIComponent(`to:${to}`)}`)).json()) as {
      messages: { Subject: string; MessageID: string }[];
    };
    expect(search.messages[0]?.Subject).toBe("Invitation à rejoindre Acme");
    expect(search.messages[0]?.MessageID).toBe(`${id}@ntauth.test`);
  });

  test("SEC-31 delivering an invitation (P3) logs neither the token, the link nor the address", async () => {
    const logger = createMemoryLogger("worker");
    const message = invitation(`carol-${crypto.randomUUID().slice(0, 8)}@example.test`);
    const id = await enqueueEmail(db, keyring, message);
    let calls = 0;
    // The relay refuses once with an answer that quotes the recipient, as real SMTP servers do.
    const flaky: Mailer = {
      send: async email => {
        calls += 1;
        if (calls === 1) {
          throw Object.assign(new Error(`450 4.2.0 <${email.to}>: mailbox busy, ${email.text}`), { responseCode: 450 });
        }
      },
    };
    const processor = processorWith(flaky, logger);
    expect(await processor.runOnce()).toBe(true);
    expect(await jobRow(id)).toMatchObject({ status: "available", lastErrorCode: "SMTP_TEMPORARY" });
    await db
      .update(jobs)
      .set({ availableAt: new Date(Date.now() - 1000) })
      .where(eq(jobs.id, id));
    expect(await processor.runOnce()).toBe(true);
    expect(await jobRow(id)).toMatchObject({ status: "completed", attempts: 2 });
    const logs = JSON.stringify(logger.lines());
    expect(logs).toContain("job.retry_scheduled");
    expect(logs).toContain("job.completed");
    const { acceptUrl } = message.variables;
    for (const needle of [message.to, acceptUrl, acceptUrl.split("#token=")[1]!, "#token=", "mailbox busy"]) {
      expect(logs.includes(needle), `worker logs contain ${needle}`).toBe(false);
    }
  });

  test("a job whose worker died is claimed again after the lock timeout", async () => {
    const id = await enqueueEmail(db, keyring, invitation());
    await db
      .update(jobs)
      .set({ status: "running", attempts: 1, lockedAt: new Date(Date.now() - 120_000), lockedBy: "dead" })
      .where(eq(jobs.id, id));
    await processorWith({ send: async () => {} }).runOnce();
    expect(await jobRow(id)).toMatchObject({ status: "completed", attempts: 2 });
  });
});

describe("SEC-20 retention purges", () => {
  test("SEC-20 only old terminal jobs disappear; audit purge goes through the guarded setting", async () => {
    const days = (count: number) => new Date(Date.now() - count * 86_400_000);
    const insert = (values: Partial<typeof jobs.$inferInsert>) =>
      db
        .insert(jobs)
        .values({ type: "email", payload: { template: "email.mfa_changed", locale: "fr" }, ...values })
        .returning();
    const [oldCompleted] = await insert({ status: "completed", completedAt: days(31) });
    const [oldFailed] = await insert({ status: "failed", completedAt: days(40) });
    const [recent] = await insert({ status: "completed", completedAt: days(2) });
    const [available] = await insert({ status: "available", availableAt: days(60) });
    const [running] = await insert({ status: "running", lockedAt: new Date(), lockedBy: "w" });
    await recordAudit(db, {
      action: "auth.sign_out",
      outcome: "success",
      actor: { type: "system" },
      requestId: crypto.randomUUID(),
      resourceType: "session",
    });
    await db.execute(sql`alter table audit_events disable trigger audit_events_immutable_update`);
    await db.execute(sql`update audit_events set created_at = now() - interval '400 days'`);
    await db.execute(sql`alter table audit_events enable trigger audit_events_immutable_update`);
    const user = await insertTestUser(db);
    await db.insert(schema.verification).values([
      { id: "expired", identifier: "x", value: "y", expiresAt: days(1) },
      { id: "valid", identifier: "x", value: "y", expiresAt: new Date(Date.now() + 60_000) },
    ]);
    await db
      .insert(schema.passwordResetRequests)
      .values({ userId: user.id, tokenHash: "a".repeat(64), expiresAt: days(8) });
    await db.execute(sql`update password_reset_requests set created_at = now() - interval '8 days'`);

    const result = await runPurges({ db, keyring, jobRetentionDays: 30, auditRetentionDays: 365 });
    expect(result).toMatchObject({ jobs: 2, verifications: 1, passwordResets: 1, auditEvents: 1 });
    const remaining = (await db.select({ id: jobs.id }).from(jobs)).map(row => row.id).toSorted();
    expect(remaining).toEqual([recent!.id, available!.id, running!.id].toSorted());
    expect(remaining).not.toContain(oldCompleted!.id);
    expect(remaining).not.toContain(oldFailed!.id);
    const actions = (await db.select({ action: auditEvents.action }).from(auditEvents))
      .map(row => row.action)
      .toSorted();
    expect(actions).toEqual(["system.audit.purged", "system.jobs.purged"]);
  });
});

describe("NTAUTH-144 masked recipient of failed emails", () => {
  /** The whole row as PostgreSQL prints it: every column, clear or not. */
  async function rowText(id: string): Promise<string> {
    const rows = await db.execute<{ row: string }>(sql`select jobs::text as row from jobs where id = ${id}`);
    return rows[0]?.row ?? "";
  }

  test("NTAUTH-144 a job failed for good keeps the masked recipient, never the full address", async () => {
    const message = invitation("alice.martin@example.test");
    const id = await enqueueEmail(db, keyring, message);
    expect((await jobRow(id)).recipientHint).toBe("a•••@example.test");
    expect(await rowText(id)).not.toContain(message.to);

    const rejecting: Mailer = {
      send: async () => {
        throw Object.assign(new Error("550 5.1.1 unknown user"), { responseCode: 550 });
      },
    };
    expect(await processorWith(rejecting).runOnce()).toBe(true);
    const failed = await jobRow(id);
    // SEC-11: the encrypted part is gone; only the hint stays for diagnosis.
    expect(failed).toMatchObject({
      status: "failed",
      lastErrorCode: "SMTP_REJECTED",
      encryptedPayload: null,
      recipientHint: "a•••@example.test",
    });
    const text = await rowText(id);
    for (const needle of [message.to, "alice.martin", message.variables.acceptUrl, "Bob", "Acme"]) {
      expect(text.includes(needle), `failed job row contains ${needle}`).toBe(false);
    }
  });

  test("NTAUTH-144 the database refuses a full address as a hint", async () => {
    for (const hint of ["alice@example.test", "al•••@example.test", "a•••@x@y", "anything"]) {
      const insert = db.insert(jobs).values({ type: "email", payload: {}, recipientHint: hint });
      await expect(insert).rejects.toThrow();
    }
    for (const hint of ["a•••@example.test", "•••@example.test", "•••"]) {
      await db.insert(jobs).values({ type: "email", payload: {}, recipientHint: hint });
    }
  });

  test("NTAUTH-144 the hint disappears with the job at the retention purge (JOB_RETENTION_DAYS)", async () => {
    const old = await enqueueEmail(db, keyring, invitation("old@example.test"));
    const recent = await enqueueEmail(db, keyring, invitation("recent@example.test"));
    const fail = (id: string, ageDays: number) =>
      db.execute(sql`
        update jobs set status = 'failed', encrypted_payload = null, last_error_code = 'SMTP_REJECTED',
          completed_at = now() - (${ageDays} * interval '1 day')
        where id = ${id}`);
    await fail(old, 31);
    await fail(recent, 29);

    const result = await runPurges({ db, keyring, jobRetentionDays: 30, auditRetentionDays: 365 });
    expect(result.jobs).toBe(1);
    const hints = await db.select({ id: jobs.id, hint: jobs.recipientHint }).from(jobs);
    expect(hints).toEqual([{ id: recent, hint: "r•••@example.test" }]);
  });
});

describe("SEC-15 progressive re-encryption", () => {
  test("SEC-15 values move to the active version, then the old key can be retired", async () => {
    const ids = await Promise.all(
      [1, 2, 3].map(index => enqueueEmail(db, keyring, invitation(`u${index}@example.test`)))
    );
    const user = await insertTestUser(db);
    await db
      .insert(schema.mfaEnrollments)
      .values({ userId: user.id, encryptedSecret: keyring.encrypt("totp", "JBSWY3DP"), verifiedAt: new Date() });
    const v2 = generateKeyEntry(2);
    const rotated = createKeyring(`${v2},${v1}`);
    expect(
      await reencryptBatch({ db, keyring: rotated, jobRetentionDays: 30, auditRetentionDays: 365, batchSize: 2 })
    ).toBe(3);
    expect(
      await reencryptBatch({ db, keyring: rotated, jobRetentionDays: 30, auditRetentionDays: 365, batchSize: 2 })
    ).toBe(1);
    expect(await reencryptBatch({ db, keyring: rotated, jobRetentionDays: 30, auditRetentionDays: 365 })).toBe(0);
    const retired = createKeyring(v2);
    for (const id of ids)
      expect(retired.decrypt("outbox", (await jobRow(id)).encryptedPayload ?? "")).toContain("@example.test");
    const [enrollment] = await db.select().from(schema.mfaEnrollments);
    expect(retired.decrypt("totp", enrollment!.encryptedSecret ?? "")).toBe("JBSWY3DP");
    expect(await db.$count(auditEvents, eq(auditEvents.action, "system.keyring.reencrypted"))).toBeGreaterThanOrEqual(
      2
    );
  });
});
