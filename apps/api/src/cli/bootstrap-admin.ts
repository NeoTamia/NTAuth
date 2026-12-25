// `bun run db:bootstrap-admin` (P1). Skeleton from the socle; lot L1 implements
// `bootstrapPlatformAdmin` and lot L4 adds the first signing key (SEC-35). Non-interactive input:
// NTAUTH_BOOTSTRAP_ADMIN_EMAIL, NTAUTH_BOOTSTRAP_ADMIN_NAME and NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE.
import { bootstrapPlatformAdmin, createDatabase, NotImplementedError, runMigrations } from "@neotamia/ntauth-database";
import { hashPassword } from "better-auth/crypto";
import { loadApiEnv } from "../env";

async function readInput(): Promise<{ email: string; name: string; password: string }> {
  const email = process.env.NTAUTH_BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  const name = process.env.NTAUTH_BOOTSTRAP_ADMIN_NAME?.trim();
  const passwordFile = process.env.NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE;
  if (!email || !name || !passwordFile) {
    throw new Error(
      "Set NTAUTH_BOOTSTRAP_ADMIN_EMAIL, NTAUTH_BOOTSTRAP_ADMIN_NAME and NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE"
    );
  }
  const password = (await Bun.file(passwordFile).text()).trim();
  if (password.length < 12 || password.length > 128) throw new Error("The password must be 12 to 128 characters");
  return { email, name, password };
}

const env = await loadApiEnv();
const input = await readInput();
await runMigrations(env.databaseUrl);
const { client, db } = createDatabase(env.databaseUrl, { max: 1 });
try {
  const result = await bootstrapPlatformAdmin(db, {
    email: input.email,
    name: input.name,
    passwordHash: await hashPassword(input.password),
  });
  console.info(result.created ? "Platform administrator created" : "A platform administrator already exists");
} catch (error) {
  console.error(error instanceof NotImplementedError ? error.message : "Bootstrap failed");
  process.exitCode = 1;
} finally {
  await client.end({ timeout: 5 });
}
