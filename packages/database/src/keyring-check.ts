import { sql } from "drizzle-orm";
import type { Executor } from "./client";

/**
 * Keyring versions used by stored ciphertexts (`v<n>:` prefix). The API and the worker refuse to
 * start when one of them is missing from DATA_ENCRYPTION_KEYS (SEC-15).
 */
export async function listStoredKeyVersions(db: Executor): Promise<number[]> {
  const rows = await db.execute<{ version: number }>(sql`
    select distinct substring(value from '^v([0-9]+):')::integer as version
    from (
      select encrypted_secret as value from mfa_enrollments where encrypted_secret is not null
      union all
      select pending_encrypted_secret from mfa_enrollments where pending_encrypted_secret is not null
      union all
      select encrypted_payload from jobs where encrypted_payload is not null
    ) as stored
    order by version
  `);
  return rows.map(row => Number(row.version));
}

/** Throws a message without key material when a stored version is not in the keyring. */
export async function assertKeyringCoversDatabase(db: Executor, versions: readonly number[]): Promise<void> {
  const missing = (await listStoredKeyVersions(db)).filter(version => !versions.includes(version));
  if (missing.length > 0) {
    throw new Error(
      `DATA_ENCRYPTION_KEYS lacks version(s) ${missing.map(version => `v${version}`).join(", ")} used by stored data`
    );
  }
}
