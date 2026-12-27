// SEC-10 contract with Better Auth: the pinned generator's tables and columns must all exist in
// packages/database/src/schema. Runs `bunx auth@<pinned version> generate` in a temporary folder
// inside apps/api, so the configuration resolves the workspace's Better Auth packages.
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { schema } from "@neotamia/ntauth-database";
import { getTableConfig, PgTable } from "drizzle-orm/pg-core";

// The generator version is the catalog pin of better-auth, so an upgrade reruns this contract.
const rootManifest = (await Bun.file(join(import.meta.dir, "../../../../package.json")).json()) as {
  workspaces: { catalog: Record<string, string> };
};
const betterAuthVersion = rootManifest.workspaces.catalog["better-auth"];

// Columns NTAuth adds on top of the generator output (spec 3.5).
const NTAUTH_EXTENSIONS: Record<string, string[]> = {
  user: ["status", "status_changed_at", "deleted_at", "auth_generation"],
  session: ["mfa_verified_until"],
  oauth_client: ["tokens_valid_after"],
};

const directory = join(import.meta.dir, `../../.schema-contract-${crypto.randomUUID().slice(0, 8)}`);

afterAll(() => rmSync(directory, { recursive: true, force: true }));

function ourTables(): Map<string, Set<string>> {
  const tables = new Map<string, Set<string>>();
  for (const value of Object.values(schema)) {
    if (!(value instanceof PgTable)) continue;
    const config = getTableConfig(value);
    tables.set(config.name, new Set(config.columns.map(column => column.name)));
  }
  return tables;
}

function generatedTables(source: string): Map<string, Set<string>> {
  const tables = new Map<string, Set<string>>();
  const pattern = /pgTable\(\s*"([a-z_]+)"\s*,\s*\{([\s\S]*?)\n\s*\}/g;
  for (const match of source.matchAll(pattern)) {
    const columns = new Set(
      [...(match[2] ?? "").matchAll(/\b[a-z]+\(\s*['"]([a-z_]+)['"]/g)].map(column => column[1] ?? "")
    );
    tables.set(match[1] ?? "", columns);
  }
  return tables;
}

describe("SEC-10 Better Auth schema contract", () => {
  test(`SEC-10 every table and column of auth@${betterAuthVersion} generate exists in the schema`, async () => {
    mkdirSync(directory, { recursive: true });
    await Bun.write(
      join(directory, "auth.ts"),
      `import { drizzleAdapter } from "@better-auth/drizzle-adapter/relations-v2";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
export const auth = betterAuth({
  baseURL: "https://auth.example.test",
  secret: "schema-contract-only-secret-0123456789abcdef",
  database: drizzleAdapter({} as never, { provider: "pg" }),
  emailAndPassword: { enabled: true },
  plugins: [jwt(), oauthProvider({ loginPage: "/sign-in", consentPage: "/consent" })],
});
`
    );
    const output = join(directory, "generated.ts");
    const process = Bun.spawn(
      [
        "bunx",
        `auth@${betterAuthVersion}`,
        "generate",
        "--config",
        join(directory, "auth.ts"),
        "--output",
        output,
        "--yes",
      ],
      {
        cwd: join(import.meta.dir, "../.."),
        stdout: "pipe",
        stderr: "pipe",
        env: { ...Bun.env, BETTER_AUTH_SECRET: undefined },
      }
    );
    expect(await process.exited).toBe(0);
    const generated = generatedTables(await Bun.file(output).text());
    const ours = ourTables();
    expect(generated.size).toBeGreaterThanOrEqual(12);
    const missing: string[] = [];
    for (const [table, columns] of generated) {
      const existing = ours.get(table);
      if (!existing) {
        missing.push(table);
        continue;
      }
      for (const column of columns) if (!existing.has(column)) missing.push(`${table}.${column}`);
    }
    expect(missing).toEqual([]);
    for (const [table, extensions] of Object.entries(NTAUTH_EXTENSIONS)) {
      for (const column of extensions) expect(generated.get(table)?.has(column)).toBe(false);
    }
  }, 240_000);
});
