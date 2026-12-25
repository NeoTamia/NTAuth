// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { generateTotp, MINUTE, SECOND } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { createUserWithPassword, signIn } from "../../support/runtime";
import {
  auditEvents,
  challenge,
  createAdmin,
  createIdentityHarness,
  emailJobs,
  enroll,
  enrollmentRow,
  nextStep,
  wrongCode,
  type IdentityHarness,
} from "./helpers";

let harness: IdentityHarness;

beforeAll(async () => {
  harness = await createIdentityHarness();
});

afterAll(async () => {
  await harness.runtime.close();
});

beforeEach(async () => {
  await resetDatabase(harness.runtime.connection.db);
  harness.clock.set(new Date());
  harness.newPeer();
});

const now = () => harness.clock.now();
const resetMfaOf = (client: Awaited<ReturnType<typeof signIn>>, userId: string) =>
  client.delete(`/api/v1/users/${userId}/mfa`);

async function sessionElevations(userId: string) {
  return harness.runtime.connection.db
    .select({ id: schema.session.id, until: schema.session.mfaVerifiedUntil })
    .from(schema.session)
    .where(eq(schema.session.userId, userId));
}

describe("P2 enrollment and step-up", () => {
  test("P2 a platform route needs enrollment (428), then a challenge (403), then succeeds", async () => {
    const { runtime } = harness;
    const admin = await createAdmin(runtime);
    const target = await createUserWithPassword(runtime);
    const client = await signIn(runtime, admin);
    expect((await resetMfaOf(client, target.id)).problem?.code).toBe("MFA_ENROLLMENT_REQUIRED");

    const status = await client.get<{ state: string; required: boolean }>("/api/v1/mfa/status");
    expect(status.body).toMatchObject({ state: "not_enrolled", required: true, elevatedUntil: null });

    const started = await client.post<{ secret: string; otpauthUri: string; expiresAt: string }>(
      "/api/v1/mfa/enrollment",
      { password: admin.password }
    );
    expect(started.status).toBe(201);
    expect(started.body.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(started.body.otpauthUri).toStartWith("otpauth://totp/NTAuth:");
    expect(started.body.otpauthUri).toContain(`secret=${started.body.secret}`);
    expect(new Date(started.body.expiresAt).getTime() - now().getTime()).toBe(10 * MINUTE);
    expect((await client.get<{ state: string }>("/api/v1/mfa/status")).body.state).toBe("pending");
    // The secret is stored encrypted with the dedicated keyring (SEC-15), never in clear.
    const pending = await enrollmentRow(runtime, admin.id);
    expect(pending?.pendingEncryptedSecret).toMatch(/^v1:/);
    expect(pending?.pendingEncryptedSecret).not.toContain(started.body.secret);

    const verified = await client.post<{ elevatedUntil: string }>("/api/v1/mfa/enrollment/verify", {
      code: generateTotp(started.body.secret, now()),
    });
    expect(verified.status).toBe(200);
    expect(new Date(verified.body.elevatedUntil).getTime() - now().getTime()).toBe(10 * MINUTE);
    expect((await resetMfaOf(client, target.id)).status).toBe(204);

    // A second session of the same admin is not elevated: elevation is per session.
    const other = await signIn(runtime, admin);
    expect((await resetMfaOf(other, target.id)).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    nextStep(harness.clock);
    const elevated = await challenge(other, generateTotp(started.body.secret, now()));
    expect(elevated.status).toBe(200);
    expect((await resetMfaOf(other, target.id)).status).toBe(204);

    // Elevation lasts 10 minutes.
    harness.clock.advance(10 * MINUTE + SECOND);
    expect((await resetMfaOf(other, target.id)).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    const me = await other.get<{ mfa: { state: string; elevatedUntil: string | null } }>("/api/v1/me");
    expect(me.body.mfa).toMatchObject({ state: "verified", elevatedUntil: null });
  });

  test("NTAUTH-132 /mfa/status and /me give the verification date of the current enrollment", async () => {
    const { runtime } = harness;
    const admin = await createAdmin(runtime);
    const client = await signIn(runtime, admin);
    type Status = { state: string; enrolledAt: string | null };
    const enrolledAt = async () => ({
      status: (await client.get<Status>("/api/v1/mfa/status")).body.enrolledAt,
      me: (await client.get<{ mfa: Status }>("/api/v1/me")).body.mfa.enrolledAt,
    });
    expect(await enrolledAt()).toEqual({ status: null, me: null });

    const started = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password: admin.password });
    // A pending enrollment is not an enrollment yet.
    expect(await enrolledAt()).toEqual({ status: null, me: null });
    const verifiedAt = now().toISOString();
    await client.post("/api/v1/mfa/enrollment/verify", { code: generateTotp(started.body.secret, now()) });
    expect(await enrolledAt()).toEqual({ status: verifiedAt, me: verifiedAt });

    // Replacing the device moves the date only once the new device is confirmed.
    harness.clock.advance(MINUTE);
    const replacement = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", {
      password: admin.password,
    });
    expect(await enrolledAt()).toEqual({ status: verifiedAt, me: verifiedAt });
    const replacedAt = now().toISOString();
    await client.post("/api/v1/mfa/enrollment/verify", { code: generateTotp(replacement.body.secret, now()) });
    expect(await enrolledAt()).toEqual({ status: replacedAt, me: replacedAt });
  });

  test("an expired pending enrollment cannot be confirmed", async () => {
    const user = await createUserWithPassword(harness.runtime);
    const client = await signIn(harness.runtime, user);
    const started = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password: user.password });
    harness.clock.advance(10 * MINUTE + SECOND);
    const late = await client.post("/api/v1/mfa/enrollment/verify", {
      code: generateTotp(started.body.secret, now()),
    });
    expect(late.problem?.code).toBe("MFA_CHALLENGE_INVALID");
    expect((await client.get<{ state: string }>("/api/v1/mfa/status")).body.state).toBe("not_enrolled");
  });

  test("a wrong password starts nothing", async () => {
    const user = await createUserWithPassword(harness.runtime);
    const client = await signIn(harness.runtime, user);
    const refused = await client.post("/api/v1/mfa/enrollment", { password: "not-the-password" });
    expect(refused.status).toBe(403);
    expect(refused.problem?.code).toBe("CURRENT_PASSWORD_INVALID");
    expect(await enrollmentRow(harness.runtime, user.id)).toBeUndefined();
    expect(await auditEvents(harness.runtime, "mfa.enrollment.started", "denied")).toHaveLength(1);
  });
});

describe("SEC-03 protected re-enrollment", () => {
  test("SEC-03 (a) a session without elevation cannot replace the factor, the old one still elevates", async () => {
    const { runtime } = harness;
    const admin = await createAdmin(runtime);
    const secret = await enroll(harness, await signIn(runtime, admin), admin.password);
    const before = await enrollmentRow(runtime, admin.id);

    const client = await signIn(runtime, admin);
    const refused = await client.post("/api/v1/mfa/enrollment", { password: admin.password });
    expect(refused.status).toBe(403);
    expect(refused.problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    expect(await enrollmentRow(runtime, admin.id)).toMatchObject({
      encryptedSecret: before?.encryptedSecret,
      pendingEncryptedSecret: null,
    });

    nextStep(harness.clock);
    expect((await challenge(client, generateTotp(secret, now()))).status).toBe(200);
  });

  test("SEC-03 (b) and (c) the old secret stays valid until the new one is confirmed, then it is refused", async () => {
    const { runtime } = harness;
    const admin = await createAdmin(runtime);
    const client = await signIn(runtime, admin);
    const oldSecret = await enroll(harness, client, admin.password);
    const bystander = await signIn(runtime, admin);
    nextStep(harness.clock);
    expect((await challenge(bystander, generateTotp(oldSecret, now()))).status).toBe(200);

    // The enrolling session is still elevated by its first enrollment.
    const started = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password: admin.password });
    expect(started.status).toBe(201);
    const newSecret = started.body.secret;
    expect(newSecret).not.toBe(oldSecret);

    // Pending: the old secret alone elevates, the new one is not accepted by challenges yet.
    const third = await signIn(runtime, admin);
    nextStep(harness.clock);
    expect((await challenge(third, generateTotp(newSecret, now()))).problem?.code).toBe("MFA_CHALLENGE_INVALID");
    expect((await challenge(third, generateTotp(oldSecret, now()))).status).toBe(200);

    nextStep(harness.clock);
    const confirmed = await client.post("/api/v1/mfa/enrollment/verify", { code: generateTotp(newSecret, now()) });
    expect(confirmed.status).toBe(200);

    // Every other session lost its elevation; the confirming one is elevated.
    const sessions = await sessionElevations(admin.id);
    const elevated = sessions.filter(row => row.until && row.until > now());
    expect(elevated).toHaveLength(1);
    const row = await enrollmentRow(runtime, admin.id);
    expect(row).toMatchObject({ pendingEncryptedSecret: null, failedAttempts: 0 });

    nextStep(harness.clock);
    expect((await challenge(bystander, generateTotp(oldSecret, now()))).problem?.code).toBe("MFA_CHALLENGE_INVALID");
    expect((await challenge(bystander, generateTotp(newSecret, now()))).status).toBe(200);

    // Notified and audited, twice in total (first enrollment, replacement).
    expect(await emailJobs(runtime, "email.mfa_changed")).toHaveLength(2);
    const audits = await auditEvents(runtime, "mfa.enrollment.verified", "success");
    expect(audits.map(event => event.metadata.replaced).toSorted()).toEqual([false, true]);
    expect(audits.find(event => event.metadata.replaced)?.metadata.clearedElevations).toBe(2);
  });

  test("SEC-03 (d) reset by another elevated admin only, never on oneself", async () => {
    const { runtime } = harness;
    const operator = await createAdmin(runtime);
    const lost = await createAdmin(runtime);
    const lostClient = await signIn(runtime, lost);
    await enroll(harness, lostClient, lost.password);
    const operatorClient = await signIn(runtime, operator);
    const operatorSecret = await enroll(harness, operatorClient, operator.password);

    expect((await resetMfaOf(operatorClient, operator.id)).problem?.code).toBe("SELF_MODIFICATION_FORBIDDEN");

    const notElevated = await signIn(runtime, operator);
    expect((await resetMfaOf(notElevated, lost.id)).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    expect(await enrollmentRow(runtime, lost.id)).toBeDefined();

    const reset = await resetMfaOf(operatorClient, lost.id);
    expect(reset.status).toBe(204);
    expect(await enrollmentRow(runtime, lost.id)).toBeUndefined();
    expect((await sessionElevations(lost.id)).every(row => row.until === null)).toBe(true);
    const audits = await auditEvents(runtime, "mfa.reset", "success");
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ actorUserId: operator.id, resourceId: lost.id });
    expect(await emailJobs(runtime, "email.mfa_reset")).toHaveLength(1);

    // The lost admin is back to 428 and can enroll a new device with the password alone.
    expect((await resetMfaOf(lostClient, operator.id)).problem?.code).toBe("MFA_ENROLLMENT_REQUIRED");
    expect((await lostClient.post("/api/v1/mfa/enrollment", { password: lost.password })).status).toBe(201);

    // Unknown target: 404; the operator's own factor is untouched.
    expect((await resetMfaOf(operatorClient, "usr_unknown")).status).toBe(404);
    nextStep(harness.clock);
    expect((await challenge(notElevated, generateTotp(operatorSecret, now()))).status).toBe(200);
  });

  test("SEC-03 (e) F3: a stolen password cannot re-enroll the attacker's device", async () => {
    const { runtime } = harness;
    const admin = await createAdmin(runtime);
    const target = await createUserWithPassword(runtime);
    await enroll(harness, await signIn(runtime, admin), admin.password);
    const before = await enrollmentRow(runtime, admin.id);

    // The attacker signs in with the phished password (sign-in asks no TOTP).
    const attacker = await signIn(runtime, admin);
    expect((await attacker.post("/api/v1/mfa/enrollment", { password: admin.password })).problem?.code).toBe(
      "MFA_CHALLENGE_REQUIRED"
    );
    const attackerSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    expect(
      (await attacker.post("/api/v1/mfa/enrollment/verify", { code: generateTotp(attackerSecret, now()) })).problem
        ?.code
    ).toBe("MFA_CHALLENGE_INVALID");
    expect((await challenge(attacker, generateTotp(attackerSecret, now()))).problem?.code).toBe(
      "MFA_CHALLENGE_INVALID"
    );
    expect((await resetMfaOf(attacker, target.id)).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    // No header grants an elevation any more (F4): the v1 X-NTAuth-TOTP header is ignored.
    const withHeader = await attacker.delete(`/api/v1/users/${target.id}/mfa`, {
      headers: { "x-ntauth-totp": generateTotp(attackerSecret, now()) },
    });
    expect(withHeader.problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    expect(await enrollmentRow(runtime, admin.id)).toMatchObject({
      encryptedSecret: before?.encryptedSecret,
      pendingEncryptedSecret: null,
    });
  });
});

describe("SEC-04 TOTP replay, failures and lock", () => {
  test("SEC-04 a valid code works once, across sessions", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const secret = await enroll(harness, await signIn(runtime, user), user.password);
    nextStep(harness.clock);
    const code = generateTotp(secret, now());
    const first = await signIn(runtime, user);
    const second = await signIn(runtime, user);
    expect((await challenge(first, code)).status).toBe(200);
    const replay = await challenge(second, code);
    expect(replay.status).toBe(403);
    expect(replay.problem?.code).toBe("MFA_CHALLENGE_INVALID");
  });

  test("SEC-04 only the current and the previous step are accepted", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const secret = await enroll(harness, await signIn(runtime, user), user.password);
    const client = await signIn(runtime, user);
    harness.clock.advance(5 * MINUTE);
    expect((await challenge(client, generateTotp(secret, now().getTime() - 60_000))).problem?.code).toBe(
      "MFA_CHALLENGE_INVALID"
    );
    expect((await challenge(client, generateTotp(secret, now().getTime() - 30_000))).status).toBe(200);
    nextStep(harness.clock);
    expect((await challenge(client, generateTotp(secret, now().getTime() + 30_000))).problem?.code).toBe(
      "MFA_CHALLENGE_INVALID"
    );
  });

  test("SEC-04 five failures lock for 15 minutes without evaluating codes, then a success resets", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const secret = await enroll(harness, await signIn(runtime, user), user.password);
    const client = await signIn(runtime, user);
    nextStep(harness.clock);
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      expect((await challenge(client, wrongCode(secret, now()))).problem?.code).toBe("MFA_CHALLENGE_INVALID");
    }
    const locking = await challenge(client, wrongCode(secret, now()));
    expect(locking.status).toBe(429);
    expect(locking.problem?.code).toBe("MFA_LOCKED");

    const before = await enrollmentRow(runtime, user.id);
    const locked = await challenge(client, generateTotp(secret, now()));
    expect(locked.status).toBe(429);
    expect(locked.problem?.code).toBe("MFA_LOCKED");
    const retryAfter = Number(locked.headers.get("retry-after"));
    expect(retryAfter).toBeGreaterThanOrEqual(1);
    expect(retryAfter).toBeLessThanOrEqual(900);
    expect(locked.problem?.retryAfterSeconds).toBe(retryAfter);
    // The correct code was not evaluated: nothing consumed, nothing counted.
    expect(await enrollmentRow(runtime, user.id)).toMatchObject({
      lastUsedCounter: before?.lastUsedCounter,
      failedAttempts: 5,
    });
    const status = await client.get<{ lockedUntil: string | null }>("/api/v1/mfa/status");
    expect(status.body.lockedUntil).not.toBeNull();

    harness.clock.advance(15 * MINUTE);
    expect((await challenge(client, generateTotp(secret, now()))).status).toBe(200);
    expect(await enrollmentRow(runtime, user.id)).toMatchObject({ failedAttempts: 0, lockedUntil: null });

    expect(await auditEvents(runtime, "mfa.challenge", "denied")).toHaveLength(6);
    expect(await auditEvents(runtime, "mfa.locked")).toHaveLength(1);
  });

  test("SEC-04 failures spread over three sessions lock too", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const secret = await enroll(harness, await signIn(runtime, user), user.password);
    const sessions = [await signIn(runtime, user), await signIn(runtime, user), await signIn(runtime, user)];
    nextStep(harness.clock);
    const codes: string[] = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await challenge(sessions[attempt % 3] as (typeof sessions)[number], wrongCode(secret, now()));
      codes.push(response.problem?.code ?? String(response.status));
    }
    expect(codes).toEqual([
      "MFA_CHALLENGE_INVALID",
      "MFA_CHALLENGE_INVALID",
      "MFA_CHALLENGE_INVALID",
      "MFA_CHALLENGE_INVALID",
      "MFA_LOCKED",
    ]);
    for (const client of sessions) {
      expect((await challenge(client, generateTotp(secret, now()))).problem?.code).toBe("MFA_LOCKED");
    }
  });

  test("SEC-04 enrollment confirmation failures count towards the same lock", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const client = await signIn(runtime, user);
    const started = await client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password: user.password });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await client.post("/api/v1/mfa/enrollment/verify", { code: wrongCode(started.body.secret, now()) });
    }
    const locked = await client.post("/api/v1/mfa/enrollment/verify", {
      code: generateTotp(started.body.secret, now()),
    });
    expect(locked.problem?.code).toBe("MFA_LOCKED");
    expect((await client.get<{ state: string }>("/api/v1/mfa/status")).body.state).toBe("pending");
  });

  test("SEC-04 twenty parallel challenges with the same valid code give one elevation", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const secret = await enroll(harness, await signIn(runtime, user), user.password);
    const clients: Awaited<ReturnType<typeof signIn>>[] = [];
    // One peer per sign-in: twenty sign-ins of one account from one IP would hit the sign-in limits.
    for (let index = 0; index < 20; index += 1) {
      harness.newPeer();
      clients.push(await signIn(runtime, user));
    }
    nextStep(harness.clock);
    const code = generateTotp(secret, now());
    const responses = await Promise.all(clients.map(client => challenge(client, code)));
    expect(responses.filter(response => response.status === 200)).toHaveLength(1);
    expect(responses.every(response => [200, 403, 429].includes(response.status))).toBe(true);
    const elevated = (await sessionElevations(user.id)).filter(row => row.until && row.until > now());
    // The enrolling session is elevated by its confirmation, plus exactly one challenge.
    expect(elevated).toHaveLength(2);
    expect(await auditEvents(runtime, "mfa.challenge", "success")).toHaveLength(1);
  });

  test("SEC-04 30 MFA codes per minute per IP, then RATE_LIMITED", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const client = await signIn(runtime, user);
    // Not enrolled: each call is refused quickly without touching the lock, only the IP limit counts.
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 31; attempt += 1) {
      statuses.push((await challenge(client, "000000")).status);
    }
    expect(statuses.slice(0, 30).every(code => code === 428)).toBe(true);
    expect(statuses[30]).toBe(429);
    harness.newPeer();
    expect((await challenge(client, "000000")).status).toBe(428);
  });

  test("SEC-04 and SEC-27 no code, password or secret reaches the audit log", async () => {
    const { runtime } = harness;
    const user = await createUserWithPassword(runtime);
    const client = await signIn(runtime, user);
    const secret = await enroll(harness, client, user.password);
    nextStep(harness.clock);
    const code = generateTotp(secret, now());
    await challenge(client, code);
    await challenge(client, wrongCode(secret, now()));
    const rows = await runtime.connection.db.select().from(schema.auditEvents);
    const dump = JSON.stringify(rows);
    for (const value of [secret, user.password]) expect(dump).not.toContain(value);
    // Six digits could appear by chance in a UUID: look for the code in the metadata only.
    expect(JSON.stringify(rows.map(row => row.metadata))).not.toContain(code);
    const jobs = JSON.stringify(await runtime.connection.db.select().from(schema.jobs));
    expect(jobs).not.toContain(user.email);
  });
});
