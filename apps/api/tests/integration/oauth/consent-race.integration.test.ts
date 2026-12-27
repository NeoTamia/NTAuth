// NTAUTH-138 with V2-04: a consent revocation never loses to a token request in flight. Same
// technique as refresh-race.integration.test.ts: a trigger holds the INSERT of the successor
// refresh row on an advisory lock the test owns, so the revocation lands between Better Auth's two
// rotation statements; a revocation transaction kept open makes the token after-hook wait on it.
// oxlint-disable eslint/no-await-in-loop -- polling the database state the race depends on.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema, type Transaction } from "@neotamia/ntauth-database";
import { revokeUserConsent } from "@neotamia/ntauth-database/repositories/oauth";
import type { TestHttpClient } from "@neotamia/ntauth-test-utils";
import { and, eq, isNull, sql } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import {
  backend,
  browser,
  createOAuthRuntime,
  exchangeCode,
  prepareOAuthWorld,
  refresh,
  runAuthorization,
  type OAuthFixture,
} from "./support";

const HOLD_KEY = 7_213_801;
let runtime: Runtime;
let fixture: OAuthFixture;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
  await runtime.connection.db.execute(sql`
    create or replace function test_ntauth_138_hold_insert() returns trigger language plpgsql as $fn$
    begin
      perform pg_advisory_lock_shared(${sql.raw(String(HOLD_KEY))});
      perform pg_advisory_unlock_shared(${sql.raw(String(HOLD_KEY))});
      return new;
    end $fn$
  `);
  await runtime.connection.db.execute(sql`
    create or replace trigger test_ntauth_138_hold_insert before insert on oauth_refresh_token
    for each row execute function test_ntauth_138_hold_insert()
  `);
});

afterAll(async () => {
  await runtime.connection.db.execute(sql`drop trigger if exists test_ntauth_138_hold_insert on oauth_refresh_token`);
  await runtime.connection.db.execute(sql`drop function if exists test_ntauth_138_hold_insert()`);
  await runtime.close();
});

beforeEach(async () => {
  fixture = await prepareOAuthWorld(runtime);
});

async function until(label: string, probe: () => Promise<boolean>): Promise<void> {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (await probe()) return;
    await Bun.sleep(10);
  }
  throw new Error(`timed out waiting for ${label}`);
}

/** Runs `work` in a transaction kept open until `release()`: its locks are held meanwhile. */
async function held(work: (tx: Transaction) => Promise<unknown>) {
  const ready = Promise.withResolvers<void>();
  const gate = Promise.withResolvers<void>();
  const done = runtime.connection.db.transaction(async tx => {
    await work(tx);
    ready.resolve();
    await gate.promise;
  });
  await Promise.race([ready.promise, done]);
  return {
    release: async () => {
      gate.resolve();
      await done;
    },
  };
}

const insertWaiting = async () => {
  const rows = await runtime.connection.db.execute<{ waiting: number }>(
    sql`select count(*)::int as waiting from pg_locks where locktype = 'advisory' and not granted`
  );
  return (rows[0]?.waiting ?? 0) > 0;
};

const afterHookWaiting = async () => {
  const rows = await runtime.connection.db.execute<{ waiting: number }>(sql`
    select count(*)::int as waiting from pg_stat_activity
    where wait_event_type = 'Lock' and query ilike '%auth_generation%for share%'
  `);
  return (rows[0]?.waiting ?? 0) > 0;
};

const presentedRotated = (id: string) => async () => {
  const [row] = await runtime.connection.db
    .select({ revoked: schema.oauthRefreshToken.revoked })
    .from(schema.oauthRefreshToken)
    .where(eq(schema.oauthRefreshToken.id, id));
  return row?.revoked !== null && row?.revoked !== undefined;
};

const liveFamilies = async () =>
  (
    await runtime.connection.db
      .select({ id: schema.oauthRefreshToken.id })
      .from(schema.oauthRefreshToken)
      .where(and(eq(schema.oauthRefreshToken.userId, fixture.alice.id), isNull(schema.oauthRefreshToken.revoked)))
  ).length;

async function consentId(): Promise<string> {
  const [row] = await runtime.connection.db
    .select({ id: schema.oauthConsent.id })
    .from(schema.oauthConsent)
    .where(and(eq(schema.oauthConsent.userId, fixture.alice.id), eq(schema.oauthConsent.referenceId, fixture.acme.id)));
  if (!row) throw new Error("no consent");
  return row.id;
}

async function offlineTokens(): Promise<{ client: TestHttpClient; refreshToken: string; rowId: string }> {
  const client = browser(runtime);
  const flow = await runAuthorization(client, fixture.alice, { select: fixture.acme.id });
  const tokens = await exchangeCode(backend(runtime), flow);
  expect(tokens.status).toBe(200);
  const [row] = await runtime.connection.db
    .select({ id: schema.oauthRefreshToken.id })
    .from(schema.oauthRefreshToken)
    .where(and(eq(schema.oauthRefreshToken.userId, fixture.alice.id), isNull(schema.oauthRefreshToken.revoked)));
  if (!row) throw new Error("no refresh row");
  return { client, refreshToken: tokens.body.refresh_token, rowId: row.id };
}

/** Starts a refresh and returns once Better Auth revoked the presented row and waits to insert. */
async function rotationInFlight(refreshToken: string, rowId: string) {
  const gate = await held(tx => tx.execute(sql`select pg_advisory_xact_lock(${HOLD_KEY})`));
  const pending = refresh(backend(runtime), refreshToken);
  await until("the rotation UPDATE", presentedRotated(rowId));
  await until("the held INSERT", insertWaiting);
  return { pending, gate };
}

describe("NTAUTH-138 consent revocation against token requests in flight", () => {
  test("SEC-24 V2-04 a consent revoked between the rotation statements leaves no live family", async () => {
    const { client, refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    expect((await client.delete(`/api/v1/me/oauth-consents/${await consentId()}`)).status).toBe(204);
    await gate.release();
    const rotated = await pending;
    expect(rotated.status).toBe(400);
    expect(rotated.body.error).toBe("invalid_grant");
    expect(rotated.body.refresh_token).toBeUndefined();
    expect(await liveFamilies()).toBe(0);
  }, 20_000);

  test("SEC-24 V2-04 a consent revocation still in flight when the rotation ends wins", async () => {
    const { refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    const id = await consentId();
    const revocation = await held(async tx => {
      const revoked = await revokeUserConsent(tx, { userId: fixture.alice.id, consentId: id, now: new Date() });
      if (!revoked) throw new Error("consent not revoked");
    });
    await gate.release();
    try {
      await until("the after-hook waiting on the revocation", afterHookWaiting);
    } finally {
      await revocation.release();
    }
    const rotated = await pending;
    expect(rotated.status).toBe(400);
    expect(rotated.body.error).toBe("invalid_grant");
    expect(await liveFamilies()).toBe(0);
  }, 20_000);

  test("SEC-24 V2-04 a code exchange that overlaps the revocation keeps no token", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const id = await consentId();
    // Bumped and deleted but not committed: the exchange still sees the consent, then waits.
    const revocation = await held(async tx => {
      const revoked = await revokeUserConsent(tx, { userId: fixture.alice.id, consentId: id, now: new Date() });
      if (!revoked) throw new Error("consent not revoked");
    });
    const pending = exchangeCode(backend(runtime), flow);
    try {
      await until("the after-hook waiting on the revocation", afterHookWaiting);
    } finally {
      await revocation.release();
    }
    const exchanged = await pending;
    expect(exchanged.status).toBe(400);
    expect(exchanged.body.error).toBe("invalid_grant");
    expect(exchanged.body.access_token).toBeUndefined();
    expect(await liveFamilies()).toBe(0);
  }, 20_000);
});
