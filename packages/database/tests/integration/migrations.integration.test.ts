import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import postgres from "postgres";
import { runMigrations } from "@/migrations";
import { testDatabaseUrl } from "@/test-support";

const migrationsFolder = join(import.meta.dir, "../../migrations");
const folders = readdirSync(migrationsFolder, { withFileTypes: true })
  .filter(entry => entry.isDirectory())
  .map(entry => entry.name)
  .toSorted();

// A throwaway database per run, so the down migrations never touch the shared test database.
const base = new URL(testDatabaseUrl());
const name = `ntauth_test_migrations_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
const scratchUrl = new URL(base);
scratchUrl.pathname = `/${name}`;
let admin: postgres.Sql;

async function publicTables(sql: postgres.Sql): Promise<string[]> {
  const rows = await sql<{ tablename: string }[]>`select tablename from pg_tables where schemaname = 'public'`;
  return rows.map(row => row.tablename).toSorted();
}

// CREATE and DROP DATABASE can outlast the default 5 s hook timeout on a loaded machine.
const databaseHookTimeoutMs = 30_000;

beforeAll(async () => {
  admin = postgres(base.href, { max: 1, onnotice: () => {} });
  await admin.unsafe(`create database "${name}"`);
}, databaseHookTimeoutMs);

afterAll(async () => {
  await admin.unsafe(`drop database if exists "${name}" with (force)`);
  await admin.end();
}, databaseHookTimeoutMs);

describe("SEC-10 migrations", () => {
  test("SEC-10 every migration has its snapshot and an operator down.sql", () => {
    expect(folders.length).toBeGreaterThan(0);
    for (const folder of folders) {
      const files = readdirSync(join(migrationsFolder, folder));
      expect(files).toContain("migration.sql");
      expect(files).toContain("snapshot.json");
      expect(files).toContain("down.sql");
    }
  });

  test("SEC-10 apply on an empty database, roll back with down.sql, apply again", async () => {
    await runMigrations(scratchUrl.href);
    const sql = postgres(scratchUrl.href, { max: 1, onnotice: () => {} });
    try {
      const applied = await publicTables(sql);
      expect(applied).toContain("user");
      expect(applied).toContain("oauth_authorization_contexts");
      expect(applied.length).toBe(30);
      for (const folder of folders.toReversed()) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- down migrations must run newest first, one at a time.
        await sql.file(join(migrationsFolder, folder, "down.sql"));
      }
      expect(await publicTables(sql)).toEqual([]);
      const remaining = await sql<{ count: number }[]>`select count(*)::int as count from drizzle.__drizzle_migrations`;
      expect(remaining[0]?.count).toBe(0);
      await runMigrations(scratchUrl.href);
      expect(await publicTables(sql)).toEqual(applied);
      // Running again is a no-op.
      await runMigrations(scratchUrl.href);
    } finally {
      await sql.end();
    }
  });
});
