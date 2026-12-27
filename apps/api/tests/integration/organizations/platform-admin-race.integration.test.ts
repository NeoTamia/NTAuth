// V2-15 (audit v2): two elevated platform administrators acting on each other at the same time
// always leave one active. A trigger on the test database holds the first transaction after its
// check, on an advisory lock the test owns, so the second one runs its check meanwhile, every run.
// oxlint-disable eslint/no-await-in-loop -- polling the database state the race depends on.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createTestClock } from "@neotamia/ntauth-test-utils";
import { sql } from "drizzle-orm";
import { createL2Runtime, platformAdmin, type L2Runtime } from "./support";

const HOLD_KEY = 7_215_001;
const clock = createTestClock(new Date());
let l2: L2Runtime;

beforeAll(async () => {
  l2 = await createL2Runtime(clock);
  const db = l2.runtime.connection.db;
  await db.execute(sql`
    create or replace function test_v2_15_hold_update() returns trigger language plpgsql as $fn$
    begin
      perform pg_advisory_lock_shared(${sql.raw(String(HOLD_KEY))});
      perform pg_advisory_unlock_shared(${sql.raw(String(HOLD_KEY))});
      return new;
    end $fn$
  `);
  await db.execute(sql`
    create or replace trigger test_v2_15_hold_update after update of status on "user"
    for each row execute function test_v2_15_hold_update()
  `);
});

afterAll(async () => {
  const db = l2.runtime.connection.db;
  await db.execute(sql`drop trigger if exists test_v2_15_hold_update on "user"`);
  await db.execute(sql`drop function if exists test_v2_15_hold_update()`);
  await l2.runtime.close();
});

beforeEach(async () => {
  await resetDatabase(l2.runtime.connection.db);
  clock.set(new Date());
});

async function until(label: string, probe: () => Promise<boolean>): Promise<void> {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (await probe()) return;
    await Bun.sleep(10);
  }
  throw new Error(`timed out waiting for ${label}`);
}

const waitingOn = (pattern: string) => async () => {
  const rows = await l2.runtime.connection.db.execute<{ waiting: number }>(sql`
    select count(*)::int as waiting from pg_stat_activity where wait_event_type = 'Lock' and query ilike ${pattern}
  `);
  return (rows[0]?.waiting ?? 0) > 0;
};

async function activePlatformAdmins(): Promise<number> {
  const rows = await l2.runtime.connection.db.execute<{ active: number }>(sql`
    select count(*)::int as active from platform_role_assignments p join "user" u on u.id = p.user_id
    where p.role = 'platform_admin' and u.status = 'active'
  `);
  return rows[0]?.active ?? 0;
}

/** Holds every status UPDATE of `user` until `release()`. */
async function holdStatusUpdates() {
  const ready = Promise.withResolvers<void>();
  const gate = Promise.withResolvers<void>();
  const done = l2.runtime.connection.db.transaction(async tx => {
    await tx.execute(sql`select pg_advisory_xact_lock(${HOLD_KEY})`);
    ready.resolve();
    await gate.promise;
  });
  await ready.promise;
  return {
    release: async () => {
      gate.resolve();
      await done;
    },
  };
}

describe("V2-15 last active platform administrator", () => {
  test("SEC-26 V2-15 two administrators suspending each other leave one active", async () => {
    const a = await platformAdmin(l2.runtime, clock);
    const b = await platformAdmin(l2.runtime, clock);
    const hold = await holdStatusUpdates();
    let second: Promise<{ status: number; body: unknown }> | undefined;
    try {
      // A suspends B: passes its check, updates B, then waits in the trigger before committing.
      const first = a.client.patch(`/api/v1/users/${b.id}/status`, { status: "suspended" });
      await until("the first suspension in the trigger", waitingOn("%status%"));
      // B suspends A: its check waits on the assignment rows the first transaction locked.
      second = b.client.patch(`/api/v1/users/${a.id}/status`, { status: "suspended" });
      await until("the second check", waitingOn("%platform_role_assignments%for update%"));
      await hold.release();
      expect((await first).status).toBe(200);
    } finally {
      await hold.release();
    }
    if (!second) throw new Error("the second suspension never started");
    const refused = await second;
    expect(refused.status).toBe(409);
    expect((refused.body as { code?: string }).code).toBe("LAST_PLATFORM_ADMIN_REQUIRED");
    expect(await activePlatformAdmins()).toBe(1);
  }, 20_000);
});
