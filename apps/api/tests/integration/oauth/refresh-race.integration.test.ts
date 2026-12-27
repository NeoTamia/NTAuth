// V2-04 and V2-12 (audit v2): a refresh rotation in flight never outlives a revocation of the user
// or the disabling of its client. Better Auth
// rotates in two autocommitted statements (revoke the presented row, insert its successor); a
// trigger on the test database holds the INSERT on an advisory lock the test owns, so the
// revocation lands exactly between the two statements, every run.
// oxlint-disable eslint/no-await-in-loop -- polling the database state the race depends on.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema, type Transaction } from "@neotamia/ntauth-database";
import { revokeOrganizationTokens } from "@neotamia/ntauth-database/repositories/organizations";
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

const HOLD_KEY = 7_204_001;
let runtime: Runtime;
let fixture: OAuthFixture;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
  await runtime.connection.db.execute(sql`
    create or replace function test_v2_04_hold_insert() returns trigger language plpgsql as $fn$
    begin
      perform pg_advisory_lock_shared(${sql.raw(String(HOLD_KEY))});
      perform pg_advisory_unlock_shared(${sql.raw(String(HOLD_KEY))});
      return new;
    end $fn$
  `);
  await runtime.connection.db.execute(sql`
    create or replace trigger test_v2_04_hold_insert before insert on oauth_refresh_token
    for each row execute function test_v2_04_hold_insert()
  `);
});

afterAll(async () => {
  await runtime.connection.db.execute(sql`drop trigger if exists test_v2_04_hold_insert on oauth_refresh_token`);
  await runtime.connection.db.execute(sql`drop function if exists test_v2_04_hold_insert()`);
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

const holdInserts = () => held(tx => tx.execute(sql`select pg_advisory_xact_lock(${HOLD_KEY})`));

const insertWaiting = async () => {
  const rows = await runtime.connection.db.execute<{ waiting: number }>(
    sql`select count(*)::int as waiting from pg_locks where locktype = 'advisory' and not granted`
  );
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

async function offlineTokens() {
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
  const gate = await holdInserts();
  const pending = refresh(backend(runtime), refreshToken);
  await until("the rotation UPDATE", presentedRotated(rowId));
  await until("the held INSERT", insertWaiting);
  return { pending, gate };
}

describe("V2-04 refresh rotation against revocations", () => {
  test("SEC-24 V2-04 a password change between the rotation statements leaves no live family", async () => {
    const { client, refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    const change = await client.post("/api/v1/password/change", {
      currentPassword: fixture.alice.password,
      newPassword: "V2-04-N3w-passphrase-long-enough!",
    });
    expect(change.status).toBe(204);
    await gate.release();
    const rotated = await pending;
    expect(rotated.status).toBe(400);
    expect(rotated.body.error).toBe("invalid_grant");
    expect(rotated.body.refresh_token).toBeUndefined();
    expect(await liveFamilies()).toBe(0);
  }, 20_000);

  test("SEC-24 V2-04 a revocation still in flight when the rotation ends wins", async () => {
    const { refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    // A membership revocation bumps the generation and revokes (missing the successor), then stays
    // uncommitted. (revokeUserAuthState would also delete the session the INSERT references by
    // foreign key, so the INSERT itself would wait for its commit.)
    const revocation = await held(tx => revokeOrganizationTokens(tx, fixture.acme.id, fixture.alice.id));
    await gate.release();
    try {
      await until("the after-hook waiting on the revocation", async () => {
        const rows = await runtime.connection.db.execute<{ waiting: number }>(sql`
          select count(*)::int as waiting from pg_stat_activity
          where wait_event_type = 'Lock' and query ilike '%auth_generation%for share%'
        `);
        return (rows[0]?.waiting ?? 0) > 0;
      });
    } finally {
      await revocation.release();
    }
    const rotated = await pending;
    expect(rotated.status).toBe(400);
    expect(rotated.body.error).toBe("invalid_grant");
    expect(await liveFamilies()).toBe(0);
  }, 20_000);

  test("SEC-34 V2-12 a client disabled while a rotation is in flight keeps no family", async () => {
    const { refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    // The first statement of `updateClient` when it disables, kept uncommitted.
    const disabling = await held(tx =>
      tx.update(schema.oauthClient).set({ disabled: true }).where(eq(schema.oauthClient.clientId, "ntscout"))
    );
    await gate.release();
    try {
      await until("the after-hook waiting on the client row", async () => {
        const rows = await runtime.connection.db.execute<{ waiting: number }>(sql`
          select count(*)::int as waiting from pg_stat_activity
          where wait_event_type = 'Lock' and query ilike '%oauth_client%for share%'
        `);
        return (rows[0]?.waiting ?? 0) > 0;
      });
    } finally {
      await disabling.release();
    }
    const rotated = await pending;
    expect(rotated.status).toBe(400);
    expect(rotated.body.error).toBe("invalid_client");
    expect(await liveFamilies()).toBe(0);
  }, 20_000);

  test("SEC-24 V2-04 control: without a revocation the held rotation succeeds and its token works", async () => {
    const { refreshToken, rowId } = await offlineTokens();
    const { pending, gate } = await rotationInFlight(refreshToken, rowId);
    await gate.release();
    const rotated = await pending;
    expect(rotated.status).toBe(200);
    expect(await liveFamilies()).toBe(1);
    expect((await refresh(backend(runtime), rotated.body.refresh_token)).status).toBe(200);
  }, 20_000);
});
