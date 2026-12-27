// Helpers shared by the L2 repositories (organizations, members, invitations, users, audit reads).
import { sql, type SQL, type SQLWrapper } from "drizzle-orm";
import { recordAudit, type AuditAction, type AuditEventInput } from "../../audit";
import { bumpAuthGeneration } from "../../auth-generation";
import type { Database, Executor } from "../../client";
import { DomainError, markDenialAudited } from "../../errors";

export const DEFAULT_PAGE_SIZE = 50;
export const MAX_PAGE_SIZE = 100;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** IDs from a client are checked before they reach a `uuid` column: a bad cast would be a 500. */
export function isUuid(value: string): boolean {
  return UUID.test(value);
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/** `ilike` pattern matching `query` anywhere, with the LIKE metacharacters escaped. */
export function containsPattern(query: string): string {
  return `%${query.replace(/[\\%_]/g, character => `\\${character}`)}%`;
}

export interface PageInput {
  cursor?: string | undefined;
  limit?: number | undefined;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export function pageLimit(input: PageInput): number {
  const limit = input.limit ?? DEFAULT_PAGE_SIZE;
  return Math.min(Math.max(Math.trunc(limit), 1), MAX_PAGE_SIZE);
}

/** Opaque cursor: the sort key of the last row of a page, as strings. */
export function encodeCursor(values: readonly string[]): string {
  return Buffer.from(JSON.stringify(values)).toString("base64url");
}

export function decodeCursor(cursor: string | undefined, size: number): string[] | undefined {
  if (cursor === undefined) return undefined;
  let values: unknown;
  try {
    values = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
  } catch {
    values = undefined;
  }
  if (!Array.isArray(values) || values.length !== size || !values.every(value => typeof value === "string")) {
    throw new DomainError("VALIDATION_ERROR", {
      issues: [{ path: "query:/cursor", code: "cursor", message: "Invalid cursor" }],
    });
  }
  return values as string[];
}

/** Rows were fetched with `limit + 1`: the extra row only says whether a next page exists. */
export function toPage<T>(rows: T[], limit: number, cursorOf: (row: T) => readonly string[]): Page<T> {
  const items = rows.slice(0, limit);
  const last = items.at(-1);
  return { items, nextCursor: rows.length > limit && last ? encodeCursor(cursorOf(last)) : null };
}

/**
 * Text form of a timestamp for cursors. PostgreSQL keeps microseconds and a JavaScript Date does
 * not, so a cursor built from a Date would skip or repeat rows created in the same millisecond.
 */
export function timestampKey(column: SQLWrapper): SQL<string> {
  return sql<string>`(${column})::text`;
}

export interface RequestActor {
  userId: string;
  /** Server-generated request ID (SEC-06). */
  requestId: string;
}

/** Problem codes that mean "the actor may not do this": audited as `denied` (SEC-27). */
const DENIAL_CODES = new Set([
  "FORBIDDEN",
  "SELF_MODIFICATION_FORBIDDEN",
  "LAST_OWNER_REQUIRED",
  "LAST_PLATFORM_ADMIN_REQUIRED",
]);

/**
 * Runs a mutation and, when one of its rules refuses it, records a `denied` event. The mutation's
 * transaction rolled back with its own audit rows, so the refusal is written separately.
 */
export async function auditDenials<T, A extends AuditAction>(
  db: Database,
  denial: Omit<AuditEventInput<A>, "outcome">,
  work: () => Promise<T>
): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (error instanceof DomainError && DENIAL_CODES.has(error.code)) {
      await recordAudit(db, {
        ...denial,
        outcome: "denied",
        metadata: { ...denial.metadata, reason: error.code },
      } as AuditEventInput<A>);
      markDenialAudited(error);
    }
    throw error;
  }
}

/**
 * Revokes the OAuth tokens a user holds for one organization (membership suspended or removed,
 * organization suspended): refresh families and stored access tokens bound to it (SEC-24). Token
 * and refresh also re-check the membership (lot L4), so this is defense in depth.
 */
export async function revokeOrganizationTokens(
  executor: Executor,
  organizationId: string,
  userId?: string
): Promise<number> {
  // One member: a rotation in flight then drops the token it mints (V2-04). A whole organization
  // (suspension) relies on the status checks of the next refresh and of the claims instead.
  if (userId !== undefined) await bumpAuthGeneration(executor, userId);
  const userFilter = userId === undefined ? sql`true` : sql`user_id = ${userId}`;
  const refresh = await executor.execute<{ id: string }>(sql`
    update oauth_refresh_token set revoked = now()
    where reference_id = ${organizationId} and revoked is null and ${userFilter}
    returning id
  `);
  await executor.execute(sql`
    update oauth_access_token set revoked = now()
    where reference_id = ${organizationId} and revoked is null and ${userFilter}
  `);
  return refresh.length;
}

/** True when PostgreSQL rejected a row on the named unique index. */
export function isUniqueViolation(error: unknown, constraint: string): boolean {
  for (let current: unknown = error; current; current = (current as { cause?: unknown }).cause) {
    const candidate = current as { code?: unknown; constraint_name?: unknown; constraint?: unknown };
    if (candidate.code === "23505" && (candidate.constraint_name ?? candidate.constraint) === constraint) return true;
  }
  return false;
}
