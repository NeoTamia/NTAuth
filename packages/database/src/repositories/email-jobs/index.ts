// Failed email jobs of the outbox, for platform administrators (NTAUTH-132). Only the template,
// the counters, the stable error code and a masked recipient leave this module: never the
// variables of the message (links, tokens) nor the full address (SEC-11).
import type { EmailJobState } from "@neotamia/ntauth-contracts";
import { and, desc, eq, inArray, isNotNull, or, sql } from "drizzle-orm";
import type { Executor } from "../../client";
import { DomainError } from "../../errors";
import type { Keyring } from "../../keyring";
import { decryptEmailPayload, EMAIL_JOB_TYPE } from "../../outbox";
import { jobs } from "../../schema/jobs";
import {
  decodeCursor,
  isUuid,
  pageLimit,
  timestampKey,
  toPage,
  type Page,
  type PageInput,
} from "../organizations/shared";

export interface EmailJobView {
  id: string;
  template: string;
  recipient: string | null;
  state: EmailJobState;
  attempts: number;
  maxAttempts: number;
  lastErrorCode: string | null;
  createdAt: Date;
  nextAttemptAt: Date | null;
  failedAt: Date | null;
}

export interface EmailJobListInput extends PageInput {
  state?: EmailJobState | undefined;
}

/** Failed for good: no attempt left, a permanent error or a lost lock. */
const failed = eq(jobs.status, "failed");
/** An attempt failed and the job waits for (or runs) the next one; a success clears the code. */
const retrying = and(inArray(jobs.status, ["available", "running"]), isNotNull(jobs.lastErrorCode));
/** `timestamptz::text` as PostgreSQL writes it, checked before the cast so a forged cursor is a 422. */
const TIMESTAMP_KEY = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?[+-]\d{2}(?::\d{2})?$/;

/** `alice@example.com` -> `a•••@example.com`: enough to recognise a recipient, not to read it. */
export function maskEmail(address: string): string {
  const at = address.lastIndexOf("@");
  if (at <= 0) return "•••";
  return `${address.slice(0, 1)}•••${address.slice(at)}`;
}

function maskedRecipient(keyring: Keyring, encryptedPayload: string | null): string | null {
  if (encryptedPayload === null) return null;
  try {
    return maskEmail(decryptEmailPayload(keyring, encryptedPayload).to);
  } catch {
    // A key version missing from DATA_ENCRYPTION_KEYS: the worker retries such jobs, the list
    // shows them without a recipient.
    return null;
  }
}

/** Newest first; `state` narrows to one of the two states, both by default. */
export async function listEmailJobFailures(
  db: Executor,
  keyring: Keyring,
  input: EmailJobListInput
): Promise<Page<EmailJobView>> {
  const limit = pageLimit(input);
  const cursor = decodeCursor(input.cursor, 2);
  if (cursor && (!TIMESTAMP_KEY.test(cursor[0] as string) || !isUuid(cursor[1] as string))) {
    throw new DomainError("VALIDATION_ERROR", {
      issues: [{ path: "query:/cursor", code: "cursor", message: "Invalid cursor" }],
    });
  }
  const rows = await db
    .select({
      id: jobs.id,
      payload: jobs.payload,
      encryptedPayload: jobs.encryptedPayload,
      status: jobs.status,
      attempts: jobs.attempts,
      maxAttempts: jobs.maxAttempts,
      lastErrorCode: jobs.lastErrorCode,
      availableAt: jobs.availableAt,
      completedAt: jobs.completedAt,
      createdAt: jobs.createdAt,
      cursorKey: timestampKey(jobs.createdAt),
    })
    .from(jobs)
    .where(
      and(
        eq(jobs.type, EMAIL_JOB_TYPE),
        input.state === "failed" ? failed : input.state === "retrying" ? retrying : or(failed, retrying),
        cursor ? sql`(${jobs.createdAt}, ${jobs.id}) < (${cursor[0]}::timestamptz, ${cursor[1]}::uuid)` : undefined
      )
    )
    .orderBy(desc(jobs.createdAt), desc(jobs.id))
    .limit(limit + 1);
  const page = toPage(rows, limit, row => [row.cursorKey, row.id]);
  return {
    items: page.items.map(row => {
      const isFailed = row.status === "failed";
      const template = row.payload.template;
      return {
        id: row.id,
        template: typeof template === "string" ? template.slice(0, 64) : "unknown",
        recipient: isFailed ? null : maskedRecipient(keyring, row.encryptedPayload),
        state: isFailed ? "failed" : "retrying",
        attempts: row.attempts,
        maxAttempts: row.maxAttempts,
        lastErrorCode: row.lastErrorCode,
        createdAt: row.createdAt,
        nextAttemptAt: row.status === "available" ? row.availableAt : null,
        failedAt: isFailed ? row.completedAt : null,
      };
    }),
    nextCursor: page.nextCursor,
  };
}
