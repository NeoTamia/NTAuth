// Operator CLI (SEC-03): resets the MFA of a user who lost their device when no other platform
// administrator can do it through `DELETE /api/v1/users/:userId/mfa`. Needs server access to the
// database URL and DATA_ENCRYPTION_KEYS (the notification email is encrypted in the outbox).
//   bun --env-file=.env packages/database/src/reset-mfa-cli.ts --email admin@example.test
// Secrets also come from DATABASE_URL_FILE and DATA_ENCRYPTION_KEYS_FILE.
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { eq } from "drizzle-orm";
import { createDatabase } from "./client";
import { createKeyring } from "./keyring";
import { transactWithEmail } from "./outbox";
import { resetMfa } from "./repositories/identity/mfa";
import { user } from "./schema/auth";

type Source = Record<string, string | undefined>;

async function readSecret(source: Source, name: string): Promise<string | undefined> {
  if (source[name]) return source[name];
  const file = source[`${name}_FILE`];
  return file ? (await readFile(file, "utf8")).trim() : undefined;
}

/** Returns the process exit code; prints no secret and no stack. */
export async function runResetMfaCli(
  argv: readonly string[],
  source: Source = process.env,
  print: (line: string) => void = line => console.info(line)
): Promise<number> {
  const { values } = parseArgs({
    args: [...argv],
    options: { email: { type: "string" }, "user-id": { type: "string" } },
    strict: true,
  });
  const email = values.email?.trim().toLowerCase();
  const userId = values["user-id"]?.trim();
  if (Boolean(email) === Boolean(userId)) {
    print("Usage: reset-mfa-cli --email <email> | --user-id <id>");
    return 2;
  }
  const databaseUrl = await readSecret(source, "DATABASE_URL");
  const keys = await readSecret(source, "DATA_ENCRYPTION_KEYS");
  if (!databaseUrl || !keys) {
    print("DATABASE_URL and DATA_ENCRYPTION_KEYS (or their _FILE forms) are required");
    return 2;
  }
  const keyring = createKeyring(keys);
  const { client, db } = createDatabase(databaseUrl, { max: 1 });
  try {
    const [target] = await db
      .select({ id: user.id })
      .from(user)
      .where(email ? eq(user.email, email) : eq(user.id, userId as string));
    if (!target) {
      print("No user matches");
      return 1;
    }
    const result = await transactWithEmail(db, keyring, (tx, outbox) =>
      resetMfa(
        tx,
        outbox,
        { targetUserId: target.id, actor: { type: "system" }, via: "cli" },
        { now: new Date(), requestId: crypto.randomUUID() }
      )
    );
    print(result.removed ? `MFA reset for user ${target.id}` : `User ${target.id} had no MFA enrollment`);
    return 0;
  } finally {
    await client.end({ timeout: 5 });
  }
}

if (import.meta.main) {
  try {
    process.exitCode = await runResetMfaCli(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? `MFA reset failed: ${error.name}` : "MFA reset failed");
    process.exitCode = 1;
  }
}
