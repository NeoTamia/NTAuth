// Owned by lot L1 (spec 6.3, P1). Called by the bootstrap CLI (apps/api/src/cli/bootstrap-admin.ts),
// which hashes the password with Better Auth and creates the first signing key (SEC-35).
import { sql } from "drizzle-orm";
import { recordAudit } from "./audit";
import type { Database } from "./client";
import { account, user } from "./schema/auth";
import { platformRoleAssignments } from "./schema/organizations";
import { withTransaction } from "./transaction";

export interface BootstrapAdminInput {
  email: string;
  name: string;
  /** Better Auth password hash; this package never sees the plain password. */
  passwordHash: string;
}

/** The bootstrap never elevates an identity that already exists (spec 7.1, v1 behaviour). */
export class BootstrapAdminConflictError extends Error {
  constructor() {
    super("An account already uses this email; bootstrap never promotes an existing identity");
    this.name = "BootstrapAdminConflictError";
  }
}

// Arbitrary constant pair for `pg_advisory_xact_lock`: two concurrent bootstraps run one after the other.
const BOOTSTRAP_LOCK = [107_391, 1] as const;

/**
 * Creates a verified user with the `platform_admin` role only when no platform administrator
 * exists; never promotes another existing identity. Idempotent for the same email. When another
 * administrator already exists, nothing changes and `userId` names the oldest one.
 */
export async function bootstrapPlatformAdmin(
  db: Database,
  input: BootstrapAdminInput
): Promise<{ created: boolean; userId: string }> {
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim();
  if (!email || !name || !input.passwordHash) throw new Error("Bootstrap needs an email, a name and a password hash");
  return withTransaction(db, async tx => {
    await tx.execute(sql`select pg_advisory_xact_lock(${BOOTSTRAP_LOCK[0]}, ${BOOTSTRAP_LOCK[1]})`);
    const administrators = await tx.execute<{ user_id: string; email: string }>(sql`
      select p.user_id, u.email from platform_role_assignments p join "user" u on u.id = p.user_id
      where p.role = 'platform_admin' order by p.created_at, p.user_id
    `);
    const same = administrators.find(row => row.email === email);
    if (same) return { created: false, userId: same.user_id };
    const first = administrators[0];
    if (first) return { created: false, userId: first.user_id };

    const existing = await tx.execute(sql`select 1 from "user" where email = ${email}`);
    if (existing.length > 0) throw new BootstrapAdminConflictError();

    const userId = crypto.randomUUID();
    await tx.insert(user).values({ id: userId, email, name, emailVerified: true, status: "active" });
    await tx.insert(account).values({
      id: crypto.randomUUID(),
      accountId: userId,
      providerId: "credential",
      userId,
      password: input.passwordHash,
    });
    await tx.insert(platformRoleAssignments).values({ userId, role: "platform_admin", createdByUserId: null });
    await recordAudit(tx, {
      action: "platform_admin.bootstrapped",
      outcome: "success",
      actor: { type: "system" },
      requestId: crypto.randomUUID(),
      resourceType: "user",
      resourceId: userId,
    });
    return { created: true, userId };
  });
}
