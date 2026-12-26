// Outbox consumer side: claim with FOR UPDATE SKIP LOCKED, complete or retry with a bounded
// backoff. A terminal job always loses its encrypted payload in the same statement (SEC-11).
import type { Database } from "@neotamia/ntauth-database";
import { sql } from "drizzle-orm";

export interface ClaimedJob {
  id: string;
  type: string;
  payload: Record<string, string | number | boolean | null>;
  encryptedPayload: string | null;
  attempts: number;
  maxAttempts: number;
}

/** 1 s, 2 s, 4 s... capped at 5 min. */
export function retryDelayMs(attempt: number): number {
  return Math.min(1_000 * 2 ** Math.max(0, attempt - 1), 300_000);
}

export function createJobQueue(db: Database, lockTimeoutMs: number) {
  return {
    async claim(workerId: string): Promise<ClaimedJob | undefined> {
      // Jobs whose worker died mid-flight become claimable again after the lock timeout; those
      // with no attempt left fail instead.
      await db.execute(sql`
        update jobs set status = 'failed', locked_at = null, locked_by = null, completed_at = now(),
          encrypted_payload = null, last_error_code = 'LOCK_EXPIRED'
        where status = 'running' and attempts >= max_attempts
          and locked_at <= now() - (${lockTimeoutMs} * interval '1 millisecond')
      `);
      const rows = await db.execute<{
        id: string;
        type: string;
        payload: ClaimedJob["payload"];
        encrypted_payload: string | null;
        attempts: number;
        max_attempts: number;
      }>(sql`
        with candidate as (
          select id from jobs
          where attempts < max_attempts and (
            (status = 'available' and available_at <= now())
            or (status = 'running' and locked_at <= now() - (${lockTimeoutMs} * interval '1 millisecond'))
          )
          order by available_at, created_at
          for update skip locked
          limit 1
        )
        update jobs set status = 'running', attempts = jobs.attempts + 1, locked_at = now(), locked_by = ${workerId}
        from candidate where jobs.id = candidate.id
        returning jobs.id, jobs.type, jobs.payload, jobs.encrypted_payload, jobs.attempts, jobs.max_attempts
      `);
      const row = rows[0];
      return row
        ? {
            id: row.id,
            type: row.type,
            payload: row.payload,
            encryptedPayload: row.encrypted_payload,
            attempts: row.attempts,
            maxAttempts: row.max_attempts,
          }
        : undefined;
    },

    async complete(job: ClaimedJob, workerId: string): Promise<void> {
      await db.execute(sql`
        update jobs set status = 'completed', completed_at = now(), encrypted_payload = null,
          locked_at = null, locked_by = null, last_error_code = null
        where id = ${job.id} and status = 'running' and locked_by = ${workerId}
      `);
    },

    /** Schedules a retry, or fails the job for good when no attempt is left or the error is permanent. */
    async retry(job: ClaimedJob, workerId: string, errorCode: string, permanent = false): Promise<"retry" | "failed"> {
      if (permanent || job.attempts >= job.maxAttempts) {
        await db.execute(sql`
          update jobs set status = 'failed', completed_at = now(), encrypted_payload = null,
            locked_at = null, locked_by = null, last_error_code = ${errorCode}
          where id = ${job.id} and status = 'running' and locked_by = ${workerId}
        `);
        return "failed";
      }
      await db.execute(sql`
        update jobs set status = 'available', locked_at = null, locked_by = null, last_error_code = ${errorCode},
          available_at = now() + (${retryDelayMs(job.attempts)} * interval '1 millisecond')
        where id = ${job.id} and status = 'running' and locked_by = ${workerId}
      `);
      return "retry";
    },

    async countByStatus(): Promise<{ status: string; count: number }[]> {
      return db.execute<{ status: string; count: number }>(
        sql`select status, count(*)::int as count from jobs group by status order by status`
      );
    },
  };
}

export type JobQueue = ReturnType<typeof createJobQueue>;
