// Helpers shared by the IAM repositories: canonical hashing, cursors, unique-violation mapping and
// the audit context every mutation receives.
import type { ProblemCode } from "@neotamia/ntauth-contracts/problems";
import { DomainError } from "../../errors";

/** Who performs a mutation and under which server request ID (SEC-06). */
export interface IamActor {
  userId: string;
  requestId: string;
}

/**
 * JSON with object keys sorted by code point at every level, so equal documents always hash the
 * same way whatever their key order. Locale-independent on purpose: a hash must never depend on
 * the collation of the machine that computes it.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(entry => canonicalJson(entry ?? null)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entry]) => entry !== undefined)
      .toSorted(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function sha256Hex(text: string): string {
  return new Bun.CryptoHasher("sha256").update(text).digest("hex");
}

/** SHA-256 of the canonical JSON of a policy document (stored in `iam_policy_versions`). */
export function hashPolicyDocument(document: unknown): string {
  return sha256Hex(canonicalJson(document));
}

/** Code-point order, the same in every runtime (names may contain any Unicode). */
export function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

/** Opaque cursor: the sort key of the last item of the previous page. */
export function encodeCursor(keys: readonly (string | number)[]): string {
  return Buffer.from(JSON.stringify(keys)).toString("base64url");
}

/** Decodes a cursor of `arity` keys; anything else is a client error, never a 500. */
export function decodeCursor(cursor: string | undefined, arity: number): (string | number)[] | undefined {
  if (cursor === undefined) return undefined;
  try {
    const keys: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
    if (
      Array.isArray(keys) &&
      keys.length === arity &&
      keys.every(key => (typeof key === "string" && key.length <= 256) || Number.isSafeInteger(key))
    ) {
      return keys as (string | number)[];
    }
  } catch {
    // Falls through to the validation error below.
  }
  throw new DomainError("VALIDATION_ERROR", {
    issues: [{ path: "query:/cursor", code: "cursor", message: "Invalid cursor" }],
  });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NIL_UUID = "00000000-0000-0000-0000-000000000000";

export function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

/** A cursor key used as a UUID parameter: a forged value matches nothing instead of failing the cast. */
export function uuidOrNil(value: unknown): string {
  return isUuid(value) ? value : NIL_UUID;
}

/** Takes `limit + 1` rows and turns them into a page. */
export function toPage<Row, Item>(
  rows: readonly Row[],
  limit: number,
  map: (row: Row) => Item,
  cursorOf: (row: Row) => (string | number)[]
): Page<Item> {
  const visible = rows.slice(0, limit);
  const last = visible.at(-1);
  return {
    items: visible.map(map),
    nextCursor: rows.length > limit && last !== undefined ? encodeCursor(cursorOf(last)) : null,
  };
}

function postgresError(error: unknown): { code?: string; constraint_name?: string } | undefined {
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current !== null && typeof current === "object"; depth += 1) {
    const candidate = current as { code?: unknown; constraint_name?: unknown; cause?: unknown };
    if (typeof candidate.code === "string" && /^[0-9A-Z]{5}$/.test(candidate.code)) {
      return {
        code: candidate.code,
        ...(typeof candidate.constraint_name === "string" ? { constraint_name: candidate.constraint_name } : {}),
      };
    }
    current = candidate.cause;
  }
  return undefined;
}

/**
 * Runs a write and turns a unique violation of one of `constraints` into its problem code, so a
 * concurrent duplicate answers 409 instead of 500.
 */
export async function mapUniqueViolation<T>(
  work: () => Promise<T>,
  constraints: Readonly<Record<string, ProblemCode>>
): Promise<T> {
  try {
    return await work();
  } catch (error) {
    const pg = postgresError(error);
    const code = pg?.code === "23505" && pg.constraint_name ? constraints[pg.constraint_name] : undefined;
    if (code) throw new DomainError(code);
    throw error;
  }
}

/** True for a foreign key violation (23503), used where a race removed the referenced row. */
export function isForeignKeyViolation(error: unknown): boolean {
  return postgresError(error)?.code === "23503";
}
