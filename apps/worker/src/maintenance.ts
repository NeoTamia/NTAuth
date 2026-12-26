// Hourly maintenance (SEC-20, SEC-15): retention purges and progressive re-encryption of values
// written with a key version other than the active one. Each task is audited as an aggregate.
import { recordAudit, type Database, type Keyring } from "@neotamia/ntauth-database";
import { sql } from "drizzle-orm";

export interface MaintenanceOptions {
  db: Database;
  keyring: Keyring;
  jobRetentionDays: number;
  auditRetentionDays: number;
  batchSize?: number;
}

export interface PurgeResult {
  jobs: number;
  authorizationContexts: number;
  tokenRevocations: number;
  verifications: number;
  passwordResets: number;
  auditEvents: number;
}

const count = (rows: unknown[]) => rows.length;

export async function runPurges(options: MaintenanceOptions): Promise<PurgeResult> {
  const { db } = options;
  const jobs = await db.execute(sql`
    delete from jobs where status in ('completed', 'failed')
      and completed_at < now() - (${options.jobRetentionDays} * interval '1 day')
    returning id`);
  const authorizationContexts = await db.execute(
    sql`delete from oauth_authorization_contexts where expires_at < now() returning id`
  );
  const tokenRevocations = await db.execute(
    sql`delete from oauth_token_revocations where expires_at < now() returning jti`
  );
  const verifications = await db.execute(sql`delete from verification where expires_at < now() returning id`);
  const passwordResets = await db.execute(
    sql`delete from password_reset_requests where created_at < now() - interval '7 days' returning id`
  );
  // The audit delete trigger only lets this setting through (SEC-27).
  const auditEvents = await db.transaction(async tx => {
    await tx.execute(sql`set local ntauth.audit_purge = 'enabled'`);
    return tx.execute(sql`
      delete from audit_events where created_at < now() - (${options.auditRetentionDays} * interval '1 day')
      returning id`);
  });
  const result = {
    jobs: count(jobs),
    authorizationContexts: count(authorizationContexts),
    tokenRevocations: count(tokenRevocations),
    verifications: count(verifications),
    passwordResets: count(passwordResets),
    auditEvents: count(auditEvents),
  };
  const requestId = crypto.randomUUID();
  if (result.jobs > 0) {
    await recordAudit(db, {
      action: "system.jobs.purged",
      outcome: "success",
      actor: { type: "system" },
      requestId,
      resourceType: "jobs",
      metadata: { count: result.jobs, retentionDays: options.jobRetentionDays },
    });
  }
  if (result.auditEvents > 0) {
    await recordAudit(db, {
      action: "system.audit.purged",
      outcome: "success",
      actor: { type: "system" },
      requestId,
      resourceType: "audit_events",
      metadata: { count: result.auditEvents, retentionDays: options.auditRetentionDays },
    });
  }
  return result;
}

/** Re-encrypts up to `batchSize` values per column with the active key version. */
export async function reencryptBatch(options: MaintenanceOptions): Promise<number> {
  const { db, keyring } = options;
  const limit = options.batchSize ?? 100;
  const active = `v${keyring.activeVersion}:%`;
  let total = 0;
  const columns = [
    { table: "mfa_enrollments", key: "user_id", column: "encrypted_secret", purpose: "totp" },
    { table: "mfa_enrollments", key: "user_id", column: "pending_encrypted_secret", purpose: "totp" },
    { table: "jobs", key: "id", column: "encrypted_payload", purpose: "outbox" },
  ] as const;
  for (const target of columns) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one column at a time keeps each transaction small.
    const changed = await db.transaction(async tx => {
      const rows = await tx.execute<{ id: string; value: string }>(
        sql.raw(`select ${target.key}::text as id, ${target.column} as value from ${target.table}
          where ${target.column} is not null and ${target.column} not like '${active}'
          order by ${target.key} limit ${limit} for update skip locked`)
      );
      for (const row of rows) {
        const value = keyring.encrypt(target.purpose, keyring.decrypt(target.purpose, row.value));
        // oxlint-disable-next-line eslint/no-await-in-loop -- rows are updated inside the locking transaction.
        await tx.execute(
          sql`${sql.raw(`update ${target.table} set ${target.column} = `)}${value}${sql.raw(` where ${target.key}::text = `)}${row.id}`
        );
      }
      if (rows.length > 0) {
        await recordAudit(tx, {
          action: "system.keyring.reencrypted",
          outcome: "success",
          actor: { type: "system" },
          requestId: crypto.randomUUID(),
          resourceType: target.table,
          metadata: { count: rows.length, toVersion: keyring.activeVersion, table: `${target.table}.${target.column}` },
        });
      }
      return rows.length;
    });
    total += changed;
  }
  return total;
}
