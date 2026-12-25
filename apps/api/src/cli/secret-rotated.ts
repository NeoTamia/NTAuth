// `bun run auth:secret-rotated` (SEC-15, TM-19, NTAUTH-128): run once the API has been redeployed with
// a new BETTER_AUTH_SECRETS entry in front (docs/operations/secret-rotation.md, section 1).
//   --mode scheduled                              keeps sessions and refresh families
//   --mode emergency                              deletes every session (the old secret may be known)
//   --mode emergency --revoke-offline-families    also ends every offline_access refresh family
// Writes one `auth.secret.rotated` event (actor `system`) with the active version and the counts.
// In the production image: `docker compose exec api bun cli/secret-rotated.js --mode <mode>`.
import { parseArgs } from "node:util";
import { createDatabase, recordAudit, schema, withTransaction } from "@neotamia/ntauth-database";
import type { Database } from "@neotamia/ntauth-database";
import { sql } from "drizzle-orm";
import { EnvError, loadApiEnv, type ApiEnv } from "../env";

export type SecretRotationMode = "scheduled" | "emergency";

export interface SecretRotationResult {
  activeVersion: number;
  revokedSessions: number;
  revokedRefreshTokens: number;
}

/**
 * Applies the effects of a rotation in one transaction. An emergency deletes every session: the
 * access tokens bound to them stop at the verifier, and so do the refresh tokens without
 * `offline_access`. `revokeOfflineFamilies` ends the families that outlive their session (decision 3
 * of docs/v2/l4-oauth.md): like `revokeUserAuthState`, the affected users' `auth_generation` is
 * bumped first, so a refresh rotation in flight drops what it mints (V2-04).
 */
export async function recordSecretRotation(
  db: Database,
  input: { mode: SecretRotationMode; revokeOfflineFamilies: boolean; activeVersion: number; requestId: string }
): Promise<SecretRotationResult> {
  if (input.revokeOfflineFamilies && input.mode !== "emergency") {
    throw new Error("Only an emergency rotation revokes the offline_access families");
  }
  return withTransaction(db, async tx => {
    let revokedRefreshTokens = 0;
    let revokedSessions = 0;
    if (input.revokeOfflineFamilies) {
      // First (V2-04): every user with a refresh token, revoked or not, because a rotation in flight
      // has already revoked the token it was presented and not yet inserted its successor.
      await tx.execute(sql`
        update "user" set auth_generation = auth_generation + 1
        where id in (select user_id from oauth_refresh_token)
      `);
      const refresh = await tx.execute<{ id: string }>(
        sql`update oauth_refresh_token set revoked = now() where revoked is null returning id`
      );
      revokedRefreshTokens = refresh.length;
      await tx.execute(sql`update oauth_access_token set revoked = now() where revoked is null`);
    }
    if (input.mode === "emergency") {
      revokedSessions = (await tx.delete(schema.session).returning({ id: schema.session.id })).length;
    }
    await recordAudit(tx, {
      action: "auth.secret.rotated",
      outcome: "success",
      actor: { type: "system" },
      requestId: input.requestId,
      resourceType: "auth_secret",
      resourceId: String(input.activeVersion),
      metadata: { mode: input.mode, activeVersion: input.activeVersion, revokedSessions, revokedRefreshTokens },
    });
    return { activeVersion: input.activeVersion, revokedSessions, revokedRefreshTokens };
  });
}

const USAGE = "Usage: secret-rotated --mode scheduled | --mode emergency [--revoke-offline-families]";

function parseOptions(argv: readonly string[]): { mode: SecretRotationMode; revokeOfflineFamilies: boolean } | null {
  let values: { mode?: string | undefined; "revoke-offline-families"?: boolean | undefined };
  try {
    ({ values } = parseArgs({
      args: [...argv],
      options: { mode: { type: "string" }, "revoke-offline-families": { type: "boolean" } },
      strict: true,
    }));
  } catch {
    return null;
  }
  const mode = values.mode;
  if (mode !== "scheduled" && mode !== "emergency") return null;
  const revokeOfflineFamilies = values["revoke-offline-families"] === true;
  if (revokeOfflineFamilies && mode !== "emergency") return null;
  return { mode, revokeOfflineFamilies };
}

/** Returns the process exit code; prints counts and the active version, never a secret. */
export async function runSecretRotatedCli(
  argv: readonly string[],
  loadEnv: () => Promise<ApiEnv> = () => loadApiEnv(),
  print: (line: string) => void = line => console.info(line)
): Promise<number> {
  const options = parseOptions(argv);
  if (!options) {
    print(USAGE);
    return 2;
  }
  const env = await loadEnv();
  const activeVersion = env.betterAuthSecrets[0]?.version;
  if (activeVersion === undefined) throw new Error("BETTER_AUTH_SECRETS has no active version");
  const { client, db } = createDatabase(env.databaseUrl, { max: 1 });
  try {
    const result = await recordSecretRotation(db, { ...options, activeVersion, requestId: crypto.randomUUID() });
    print(`Active BETTER_AUTH_SECRETS version: ${result.activeVersion} (${options.mode} rotation recorded)`);
    print(`Revoked: ${result.revokedSessions} sessions, ${result.revokedRefreshTokens} refresh tokens`);
    return 0;
  } finally {
    await client.end({ timeout: 5 });
  }
}

if (import.meta.main) {
  try {
    process.exitCode = await runSecretRotatedCli(process.argv.slice(2));
  } catch (error) {
    // Never print the cause: it may quote a connection string. EnvError names a variable, not a value.
    if (error instanceof EnvError) console.error(error.message);
    else console.error(error instanceof Error ? `Secret rotation failed: ${error.name}` : "Secret rotation failed");
    process.exitCode = 1;
  }
}
