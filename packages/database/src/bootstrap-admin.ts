// Owned by lot L1 (spec 6.3). The socle reserves the signature used by the bootstrap CLI
// (apps/api/src/cli/bootstrap-admin.ts), which hashes the password with Better Auth and creates
// the first signing key (SEC-35) before calling this function.
import type { Database } from "./client";
import { NotImplementedError } from "./errors";

export interface BootstrapAdminInput {
  email: string;
  name: string;
  /** Better Auth password hash; this package never sees the plain password. */
  passwordHash: string;
}

/**
 * Creates a verified user with the `platform_admin` role only when no platform administrator
 * exists; never promotes another existing identity. Idempotent for the same email.
 */
export async function bootstrapPlatformAdmin(
  _db: Database,
  _input: BootstrapAdminInput
): Promise<{ created: boolean; userId: string }> {
  throw new NotImplementedError("bootstrapPlatformAdmin (lot L1)");
}
