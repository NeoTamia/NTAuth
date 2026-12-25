// P1 and SEC-35: the first platform administrator and the first signing key, created before any
// traffic. Used by `bun run db:bootstrap-admin` (cli/bootstrap-admin.ts) and by its integration test.
import { bootstrapPlatformAdmin, createDatabase, runMigrations } from "@neotamia/ntauth-database";
import { hashPassword } from "better-auth/crypto";
import { createAuth } from "../auth/better-auth";
import { createOAuthExtension } from "../auth/oauth";
import { ensureSigningKey } from "../auth/oauth/signing-keys";
import type { ApiEnv } from "../env";
import { systemClock, type Clock } from "../http/request-context";

export interface BootstrapInput {
  email: string;
  name: string;
  password: string;
}

export interface BootstrapResult {
  created: boolean;
  userId: string;
  /** Active signing key after the bootstrap (created by it on an empty database). */
  signingKeyId: string;
}

export async function bootstrap(
  env: ApiEnv,
  input: BootstrapInput,
  options: { clock?: Clock } = {}
): Promise<BootstrapResult> {
  if (input.password.length < 12 || input.password.length > 128) {
    throw new Error("The password must be 12 to 128 characters");
  }
  await runMigrations(env.databaseUrl);
  const { client, db } = createDatabase(env.databaseUrl, { max: 1 });
  try {
    const admin = await bootstrapPlatformAdmin(db, {
      email: input.email,
      name: input.name,
      passwordHash: await hashPassword(input.password),
    });
    // The same Better Auth composition as the API (same secrets, same jwt plugin), so the key is
    // encrypted with the first BETTER_AUTH_SECRETS entry exactly as the API would encrypt it.
    const auth = createAuth({
      db,
      authBaseUrl: env.authBaseUrl,
      secrets: env.betterAuthSecrets,
      trustedOrigins: env.trustedOrigins,
      production: env.nodeEnv === "production",
      extension: createOAuthExtension(),
    });
    const signingKeyId = await ensureSigningKey(auth, { db, clock: options.clock ?? systemClock });
    return { ...admin, signingKeyId };
  } finally {
    await client.end({ timeout: 5 });
  }
}
