// Revocation generation of a user (V2-04). Better Auth rotates a refresh token in two autocommitted
// statements (revoke the presented row, insert its successor), while a revocation is one UPDATE:
// a revocation that runs between them misses the successor. Every revocation of the user's refresh
// tokens bumps `user.auth_generation` first, holding the row lock until it commits; the token
// endpoint reads the generation before the rotation and again, under FOR SHARE, after it. A change
// means a revocation overlapped the rotation, and the new token is dropped. If the revocation locks
// the row only after that second read, its UPDATE starts after the successor was committed and
// revokes it itself.
import { sql } from "drizzle-orm";
import type { Executor } from "./client";

/** First statement of a revocation transaction: takes the user row lock until commit. */
export async function bumpAuthGeneration(tx: Executor, userId: string): Promise<void> {
  await tx.execute(sql`update "user" set auth_generation = auth_generation + 1 where id = ${userId}`);
}

/** Committed generation, without waiting for revocations in flight (before a rotation). */
export async function readAuthGeneration(db: Executor, userId: string): Promise<number | undefined> {
  const rows = await db.execute<{ generation: number }>(
    sql`select auth_generation as generation from "user" where id = ${userId}`
  );
  return rows[0]?.generation;
}

/** Generation once every revocation in flight for the user has committed (after a rotation). */
export async function settledAuthGeneration(db: Executor, userId: string): Promise<number | undefined> {
  const rows = await db.execute<{ generation: number }>(
    sql`select auth_generation as generation from "user" where id = ${userId} for share`
  );
  return rows[0]?.generation;
}
