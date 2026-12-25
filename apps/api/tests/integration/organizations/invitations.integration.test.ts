// oxlint-disable eslint/no-await-in-loop -- invalid-token cases run one after another on one database.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { decryptEmailPayload, schema } from "@neotamia/ntauth-database";
import { hashInvitationToken } from "@neotamia/ntauth-database/repositories/organizations";
import { insertTestMembership, resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createLogger } from "@neotamia/ntauth-observability";
import { createTestClock, fixtures, HOUR, SECOND } from "@neotamia/ntauth-test-utils";
import { eq, sql } from "drizzle-orm";
import { browser } from "../../support/runtime";
import { auditRows, createL2Runtime, membershipOf, organizationWith, platformAdmin, signedInUser } from "./support";

const clock = createTestClock(new Date());
/** Every log line of the runtime, debug included, for the SEC-31 assertions; nothing is printed. */
const capturedLogs: string[] = [];
const { runtime, keyring } = await createL2Runtime(clock, {
  logger: createLogger("api", { sink: line => capturedLogs.push(line), minLevel: "debug" }),
});
const db = runtime.connection.db;

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(db);
  clock.set(new Date());
});

/** Opens the newest invitation email like the worker does and returns its token. */
async function tokenFromOutbox(): Promise<{ token: string; acceptUrl: string; to: string }> {
  const [job] = await db
    .select()
    .from(schema.jobs)
    .orderBy(sql`${schema.jobs.createdAt} desc`)
    .limit(1);
  if (!job?.encryptedPayload) throw new Error("No invitation email in the outbox");
  const secret = decryptEmailPayload(keyring, job.encryptedPayload);
  const { acceptUrl } = secret.variables as { acceptUrl: string };
  const token = new URL(acceptUrl).hash.replace(/^#token=/, "");
  return { token, acceptUrl, to: secret.to };
}

async function invite(client: ReturnType<typeof browser>, organizationId: string, email: string, role = "member") {
  return client.post<{ id: string; status: string; role: string; expired: boolean; invitedBy: { userId: string } }>(
    `/api/v1/organizations/${organizationId}/invitations`,
    { email, role }
  );
}

describe("P3 invitation and activation", () => {
  test("P3 owner invites, the email carries the link in its fragment, preview, accept, then sign in", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const owner = members[0]!;
    const email = fixtures.email("alice");

    const created = await invite(owner.client, organization.id, email.toUpperCase());
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({
      status: "pending",
      role: "member",
      expired: false,
      invitedBy: { userId: owner.id },
    });

    const { token, acceptUrl, to } = await tokenFromOutbox();
    expect(to).toBe(email);
    expect(acceptUrl).toBe(`https://auth.example.test/invitations/accept#token=${token}`);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const [stored] = await db.select().from(schema.invitations);
    expect(stored?.tokenHash).toBe(hashInvitationToken(token));

    const visitor = browser(runtime);
    const preview = await visitor.post<Record<string, unknown>>("/api/v1/invitations/preview", { token });
    expect(preview.status).toBe(200);
    expect(preview.body).toMatchObject({
      organizationName: organization.name,
      role: "member",
      maskedEmail: `a***@example.test`,
      accountExists: false,
    });

    const password = fixtures.password();
    const missing = await visitor.post("/api/v1/invitations/accept", { token });
    expect(missing.problem?.code).toBe("VALIDATION_ERROR");
    const accepted = await visitor.post("/api/v1/invitations/accept", { token, name: "Alice", password });
    expect(accepted.status).toBe(200);
    expect(accepted.body).toEqual({ organizationId: organization.id, next: "/sign-in" });

    const [alice] = await db.select().from(schema.user).where(eq(schema.user.email, email));
    expect(alice).toMatchObject({ name: "Alice", emailVerified: true, status: "active" });
    expect(await membershipOf(runtime, organization.id, alice!.id)).toMatchObject({ role: "member", status: "active" });
    const signedIn = await visitor.post("/api/auth/sign-in/email", { email, password });
    expect(signedIn.status).toBe(200);

    const [acceptedEvent] = await auditRows(runtime, "invitation.accepted");
    expect(acceptedEvent).toMatchObject({
      actorUserId: alice!.id,
      organizationId: organization.id,
      outcome: "success",
    });
    expect(acceptedEvent?.requestId).toBe(accepted.headers.get("x-request-id") ?? "");
    expect(acceptedEvent?.metadata).toMatchObject({ role: "member", accountCreated: true });
  });

  test("SEC-31 the logs of P3 hold neither the token, the link, the email nor the password", async () => {
    // Better Auth writes its own messages to the console: capture them with the runtime's logger.
    const consoleLines: string[] = [];
    const methods = ["debug", "info", "log", "warn", "error"] as const;
    const originals = methods.map(method => console[method]);
    for (const method of methods) {
      console[method] = (...values: unknown[]) => void consoleLines.push(values.map(String).join(" "));
    }
    capturedLogs.length = 0;
    const email = fixtures.email("carol");
    const password = fixtures.password();
    let secrets: string[];
    try {
      const { organization, members } = await organizationWith(runtime, ["owner"]);
      expect((await invite(members[0]!.client, organization.id, email.toUpperCase())).status).toBe(201);
      const { token, acceptUrl } = await tokenFromOutbox();
      secrets = [token, acceptUrl, email, email.toUpperCase(), password];
      const visitor = browser(runtime);
      expect((await visitor.post("/api/v1/invitations/preview", { token })).status).toBe(200);
      // A refused attempt logs too: a wrong token, then the right one without the password it needs.
      const unknown = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
      expect((await visitor.post("/api/v1/invitations/preview", { token: unknown })).status).toBeGreaterThanOrEqual(
        400
      );
      expect((await visitor.post("/api/v1/invitations/accept", { token })).status).toBe(422);
      const accepted = await visitor.post("/api/v1/invitations/accept", { token, name: "Carol", password });
      expect(accepted.status).toBe(200);
      expect((await visitor.post("/api/auth/sign-in/email", { email, password: `${password}x` })).status).toBe(401);
      expect((await visitor.post("/api/auth/sign-in/email", { email, password })).status).toBe(200);
    } finally {
      methods.forEach((method, index) => (console[method] = originals[index]!));
    }
    const logs = [...capturedLogs, ...consoleLines].join("\n");
    // The capture is not empty: every request of the journey left its line.
    expect(logs).toContain('"route":"/api/v1/invitations/accept"');
    for (const needle of [...secrets, "#token=", "token="]) {
      expect(logs.includes(needle), `log capture contains ${needle === password ? "the password" : needle}`).toBe(
        false
      );
    }
  });

  test("SEC-11 the outbox job and the audit hold neither the token, the link nor the email", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const email = fixtures.email("bob");
    await invite(members[0]!.client, organization.id, email);
    const { token } = await tokenFromOutbox();
    const [job] = await db.execute<{ payload: string; encrypted_payload: string }>(
      sql`select payload::text as payload, encrypted_payload from jobs`
    );
    expect(job?.payload).not.toContain(token);
    expect(job?.payload).not.toContain("#token=");
    expect(job?.payload).not.toContain(email);
    expect(job?.encrypted_payload).toMatch(/^v1:/);
    expect(job?.encrypted_payload).not.toContain(token);
    const audit = await db.execute<{ row: string }>(sql`select row_to_json(a)::text as row from audit_events a`);
    for (const { row } of audit) {
      expect(row).not.toContain(token);
      expect(row).not.toContain(email);
    }
  });

  test("an existing account joins without a new password; credentials are refused", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const existing = await signedInUser(runtime);
    await invite(members[0]!.client, organization.id, existing.email, "admin");
    const { token } = await tokenFromOutbox();
    const visitor = browser(runtime);
    expect(
      (await visitor.post<{ accountExists: boolean }>("/api/v1/invitations/preview", { token })).body.accountExists
    ).toBe(true);
    const withPassword = await visitor.post("/api/v1/invitations/accept", { token, password: fixtures.password() });
    expect(withPassword.problem?.code).toBe("VALIDATION_ERROR");
    expect((await visitor.post("/api/v1/invitations/accept", { token })).status).toBe(200);
    expect(await membershipOf(runtime, organization.id, existing.id)).toMatchObject({
      role: "admin",
      status: "active",
    });
    const accounts = await db.select().from(schema.account).where(eq(schema.account.userId, existing.id));
    expect(accounts).toHaveLength(1);
  });

  test("a removed member is re-activated by a new invitation", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const former = await signedInUser(runtime);
    await insertTestMembership(db, {
      organizationId: organization.id,
      userId: former.id,
      role: "admin",
      status: "removed",
    });
    await invite(members[0]!.client, organization.id, former.email, "member");
    const { token } = await tokenFromOutbox();
    expect((await browser(runtime).post("/api/v1/invitations/accept", { token })).status).toBe(200);
    expect(await membershipOf(runtime, organization.id, former.id)).toMatchObject({ role: "member", status: "active" });
  });

  test("an active member cannot be invited again", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const response = await invite(members[0]!.client, organization.id, members[1]!.email);
    expect(response.status).toBe(422);
    expect(response.problem?.issues?.[0]?.code).toBe("already_member");
  });
});

describe("SEC-25 invitation tokens", () => {
  test("SEC-25 expired, cancelled, reused and unknown tokens all answer the same INVITATION_INVALID", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const owner = members[0]!;
    const visitor = browser(runtime);
    const answers: unknown[] = [];
    const answer = async (path: string, body: Record<string, unknown>) => {
      const response = await visitor.post(path, body);
      const { requestId: _requestId, ...problem } = response.problem ?? {};
      answers.push([response.status, problem]);
    };

    // Unknown
    for (const path of ["/api/v1/invitations/preview", "/api/v1/invitations/accept"]) {
      await answer(path, { token: fixtures.opaqueToken(), name: "X", password: fixtures.password() });
    }
    // Expired (72 h + 1 s)
    await invite(owner.client, organization.id, fixtures.email());
    const expired = (await tokenFromOutbox()).token;
    clock.advance(72 * HOUR + SECOND);
    await answer("/api/v1/invitations/preview", { token: expired });
    await answer("/api/v1/invitations/accept", { token: expired, name: "X", password: fixtures.password() });
    clock.set(new Date());
    // Cancelled
    const cancelledInvitation = await invite(owner.client, organization.id, fixtures.email());
    const cancelled = (await tokenFromOutbox()).token;
    expect((await owner.client.delete(`/api/v1/invitations/${cancelledInvitation.body.id}`)).status).toBe(204);
    await answer("/api/v1/invitations/preview", { token: cancelled });
    await answer("/api/v1/invitations/accept", { token: cancelled, name: "X", password: fixtures.password() });
    // Reused
    await invite(owner.client, organization.id, fixtures.email());
    const used = (await tokenFromOutbox()).token;
    expect(
      (await visitor.post("/api/v1/invitations/accept", { token: used, name: "Y", password: fixtures.password() }))
        .status
    ).toBe(200);
    await answer("/api/v1/invitations/preview", { token: used });
    await answer("/api/v1/invitations/accept", { token: used, name: "Y", password: fixtures.password() });

    expect(answers).toHaveLength(8);
    const expected = [
      400,
      { type: "invitation-invalid", code: "INVITATION_INVALID", title: "Invalid invitation", status: 400 },
    ];
    for (const entry of answers) expect(entry).toEqual(expected);
  });

  test("SEC-25 two parallel acceptances of one token create one account", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const email = fixtures.email("race");
    await invite(members[0]!.client, organization.id, email);
    const { token } = await tokenFromOutbox();
    const password = fixtures.password();
    const responses = await Promise.all(
      Array.from({ length: 4 }, () =>
        browser(runtime).post("/api/v1/invitations/accept", { token, name: "Race", password })
      )
    );
    expect(responses.map(response => response.status).toSorted()).toEqual([200, 400, 400, 400]);
    expect(await db.select().from(schema.user).where(eq(schema.user.email, email))).toHaveLength(1);
    expect(await auditRows(runtime, "invitation.accepted")).toHaveLength(1);
  });

  test("re-inviting the same email cancels the previous invitation and its token", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const owner = members[0]!;
    const email = fixtures.email();
    const first = await invite(owner.client, organization.id, email);
    const firstToken = (await tokenFromOutbox()).token;
    const second = await invite(owner.client, organization.id, email, "admin");
    expect(second.status).toBe(201);
    expect((await browser(runtime).post("/api/v1/invitations/preview", { token: firstToken })).problem?.code).toBe(
      "INVITATION_INVALID"
    );
    const list = await owner.client.get<{ items: { id: string; status: string }[] }>(
      `/api/v1/organizations/${organization.id}/invitations`
    );
    expect(list.body.items.map(item => [item.id, item.status])).toEqual([
      [second.body.id, "pending"],
      [first.body.id, "cancelled"],
    ]);
    const [event] = (await auditRows(runtime, "invitation.created")).slice(-1);
    expect(event?.metadata).toMatchObject({ replacedInvitationId: first.body.id, role: "admin" });
  });

  test("the listing flags expired pending invitations", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    await invite(members[0]!.client, organization.id, fixtures.email());
    clock.advance(73 * HOUR);
    const list = await members[0]!.client.get<{ items: { expired: boolean }[] }>(
      `/api/v1/organizations/${organization.id}/invitations?status=pending`
    );
    expect(list.body.items.map(item => item.expired)).toEqual([true]);
  });
});

describe("SEC-12 invitations and owners", () => {
  test("SEC-12 an admin cannot invite an owner, nor cancel or replace an owner invitation", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "admin"]);
    const [owner, admin] = members as [(typeof members)[number], (typeof members)[number]];
    const denied = await invite(admin.client, organization.id, fixtures.email(), "owner");
    expect(denied.status).toBe(403);
    expect(await db.select().from(schema.invitations)).toHaveLength(0);
    expect(await db.select().from(schema.jobs)).toHaveLength(0);
    const [event] = await auditRows(runtime, "invitation.created");
    expect(event).toMatchObject({ outcome: "denied", actorUserId: admin.id });
    expect(event?.metadata).toEqual({ role: "owner", reason: "FORBIDDEN" });

    const email = fixtures.email();
    const ownerInvitation = await invite(owner.client, organization.id, email, "owner");
    expect(ownerInvitation.status).toBe(201);
    expect((await invite(admin.client, organization.id, email, "member")).status).toBe(403);
    expect((await admin.client.delete(`/api/v1/invitations/${ownerInvitation.body.id}`)).status).toBe(403);
    expect(
      (
        await admin.client.post(`/api/v1/organizations/${organization.id}/invitations`, {
          email: fixtures.email(),
          role: "admin",
        })
      ).status
    ).toBe(201);
  });

  test("P3 a platform administrator invites the first owner of a new organization", async () => {
    const platform = await platformAdmin(runtime, clock);
    const created = await platform.client.post<{ id: string }>("/api/v1/organizations", { name: "Acme", slug: "acme" });
    const response = await invite(platform.client, created.body.id, fixtures.email(), "owner");
    expect(response.status).toBe(201);
  });

  test("SEC-07 a cross-site invitation is refused before anything is written", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    const response = await members[0]!.client.post(
      `/api/v1/organizations/${organization.id}/invitations`,
      { email: fixtures.email(), role: "owner" },
      { origin: "https://evil.neotamia.re" }
    );
    expect(response.problem?.code).toBe("CSRF_REJECTED");
    expect(await db.select().from(schema.invitations)).toHaveLength(0);
  });
});
