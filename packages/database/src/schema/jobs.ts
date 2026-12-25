import { sql } from "drizzle-orm";
import { check, index, integer, jsonb, pgTable, text, uniqueIndex, uuid, varchar } from "drizzle-orm/pg-core";
import { createdAt, tz } from "./_columns";

export type JobStatus = "available" | "running" | "completed" | "failed";

export const jobs = pgTable(
  "jobs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    type: varchar("type", { length: 128 }).notNull(),
    deduplicationKey: varchar("deduplication_key", { length: 160 }),
    /** Non-secret data (template, locale, IDs). */
    payload: jsonb("payload").$type<Record<string, string | number | boolean | null>>().notNull(),
    /** Recipient and link, encrypted with the keyring; cleared when the job becomes terminal (SEC-11). */
    encryptedPayload: text("encrypted_payload"),
    status: varchar("status", { length: 16 }).$type<JobStatus>().notNull().default("available"),
    attempts: integer("attempts").notNull().default(0),
    maxAttempts: integer("max_attempts").notNull().default(5),
    availableAt: tz("available_at").notNull().defaultNow(),
    lockedAt: tz("locked_at"),
    lockedBy: varchar("locked_by", { length: 128 }),
    /** Stable error class (for example SMTP_TIMEOUT), never the raw SMTP server message. */
    lastErrorCode: varchar("last_error_code", { length: 64 }),
    completedAt: tz("completed_at"),
    createdAt: createdAt(),
  },
  t => [
    uniqueIndex("jobs_deduplication_key_unique").on(t.deduplicationKey),
    index("jobs_available_idx").on(t.status, t.availableAt),
    index("jobs_retention_idx").on(t.status, t.completedAt),
    check("jobs_status_check", sql`${t.status} in ('available', 'running', 'completed', 'failed')`),
    check("jobs_attempts_check", sql`${t.attempts} >= 0 and ${t.maxAttempts} > 0`),
    check(
      "jobs_terminal_check",
      sql`${t.status} not in ('completed', 'failed') or (${t.completedAt} is not null and ${t.encryptedPayload} is null)`
    ),
    check("jobs_encrypted_payload_check", sql`${t.encryptedPayload} is null or ${t.encryptedPayload} ~ '^v[0-9]+:'`),
  ]
);
