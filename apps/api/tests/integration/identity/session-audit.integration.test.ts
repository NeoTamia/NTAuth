// SEC-27 (NTAUTH-129): the Better Auth endpoints that end sessions write one audit event each, with
// the actor and the session IDs, never a session token. Requests that end nothing (no session, an
// unknown or foreign token) write nothing, like the 401 and 404 of the socle guards.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { asc, eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { browser, createTestRuntime, createUserWithPassword, signIn } from "../../support/runtime";

let runtime: Runtime;

beforeAll(async () => {
  runtime = await createTestRuntime({ env: { RATE_LIMIT_ENABLED: "false" } });
});
afterAll(async () => {
  await runtime.close();
});
beforeEach(async () => {
  await resetDatabase(runtime.connection.db);
});

const SESSION_ACTIONS = new Set(["auth.sign_out", "session.revoked", "sessions.revoked"]);

async function sessionEvents() {
  const rows = await runtime.connection.db.select().from(schema.auditEvents).orderBy(asc(schema.auditEvents.createdAt));
  return rows.filter(row => SESSION_ACTIONS.has(row.action));
}

async function sessionsOf(userId: string) {
  return runtime.connection.db
    .select({ id: schema.session.id, token: schema.session.token })
    .from(schema.session)
    .where(eq(schema.session.userId, userId));
}

/** Signs the user in `count` times; returns the clients in sign-in order with their session rows. */
async function signedIn(user: { id: string; email: string; password: string }, count: number) {
  const clients = [];
  for (let index = 0; index < count; index += 1) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one session after another, in order.
    clients.push(await signIn(runtime, user));
  }
  return clients;
}

async function currentSessionId(client: Awaited<ReturnType<typeof signIn>>): Promise<string> {
  const response = await client.get<{ session: { id: string } }>("/api/auth/get-session");
  return response.body.session.id;
}

describe("SEC-27 session audit events (NTAUTH-129)", () => {
  test("SEC-27 sign-out writes auth.sign_out for the ended session; signing out again writes nothing", async () => {
    const alice = await createUserWithPassword(runtime);
    const [client] = await signedIn(alice, 1);
    if (!client) throw new Error("no client");
    const sessionId = await currentSessionId(client);
    expect((await client.post("/api/auth/sign-out", {})).status).toBe(200);
    expect((await client.post("/api/auth/sign-out", {})).status).toBe(200);
    expect((await browser(runtime).post("/api/auth/sign-out", {})).status).toBe(200);

    const events = await sessionEvents();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: "auth.sign_out",
      outcome: "success",
      actorType: "user",
      actorUserId: alice.id,
      resourceType: "session",
      resourceId: sessionId,
      metadata: {},
    });
  });

  test("SEC-27 revoke-session writes session.revoked; a foreign or unknown token writes nothing", async () => {
    const alice = await createUserWithPassword(runtime);
    const bob = await createUserWithPassword(runtime);
    const [first, second] = await signedIn(alice, 2);
    if (!first || !second) throw new Error("no client");
    const [bobClient] = await signedIn(bob, 1);
    if (!bobClient) throw new Error("no client");
    const secondId = await currentSessionId(second);
    const target = (await sessionsOf(alice.id)).find(row => row.id === secondId);
    const [bobSession] = await sessionsOf(bob.id);
    if (!target || !bobSession) throw new Error("session rows missing");

    expect((await first.post("/api/auth/revoke-session", { token: bobSession.token })).status).toBe(200);
    expect((await first.post("/api/auth/revoke-session", { token: "unknown-token" })).status).toBe(200);
    expect(await sessionEvents()).toEqual([]);
    expect(await sessionsOf(bob.id)).toHaveLength(1);

    expect((await first.post("/api/auth/revoke-session", { token: target.token })).status).toBe(200);
    const events = await sessionEvents();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: "session.revoked",
      outcome: "success",
      actorUserId: alice.id,
      resourceType: "session",
      resourceId: secondId,
      metadata: { sessionId: secondId },
    });
    expect(JSON.stringify(events)).not.toContain(target.token);
    expect((await second.get("/api/v1/me")).status).toBe(401);
  });

  test("SEC-27 revoke-other-sessions and revoke-sessions write sessions.revoked with the count and scope", async () => {
    const alice = await createUserWithPassword(runtime);
    const [first, second, third] = await signedIn(alice, 3);
    if (!first || !second || !third) throw new Error("no client");
    const firstId = await currentSessionId(first);

    expect((await first.post("/api/auth/revoke-other-sessions", {})).status).toBe(200);
    expect((await sessionsOf(alice.id)).map(row => row.id)).toEqual([firstId]);
    expect((await first.post("/api/auth/revoke-other-sessions", {})).status).toBe(200);
    expect((await first.post("/api/auth/revoke-sessions", {})).status).toBe(200);
    expect(await sessionsOf(alice.id)).toEqual([]);
    // Signed out by the last call: no session, no actor, nothing to record.
    expect((await first.post("/api/auth/revoke-sessions", {})).status).toBe(401);

    const events = await sessionEvents();
    expect(events.map(event => [event.action, event.actorUserId, event.metadata])).toEqual([
      ["sessions.revoked", alice.id, { count: 2, scope: "others" }],
      ["sessions.revoked", alice.id, { count: 0, scope: "others" }],
      ["sessions.revoked", alice.id, { count: 1, scope: "all" }],
    ]);
    expect(events.every(event => event.resourceType === "user" && event.resourceId === alice.id)).toBe(true);
  });

  test("SEC-27 a platform admin revocation keeps its own event: no sessions.revoked twice", async () => {
    const alice = await createUserWithPassword(runtime);
    await signedIn(alice, 2);
    const { revokeUserSessions } = await import("@neotamia/ntauth-database/repositories/users");
    await revokeUserSessions(runtime.connection.db, {
      actor: { userId: alice.id, requestId: crypto.randomUUID() },
      userId: alice.id,
    });
    expect(await sessionEvents()).toEqual([]);
  });
});
