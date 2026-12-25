// Owned by lot L2 (spec 6.3). Signature reserved by the socle for the lifecycle routes.
import type { Transaction } from "../../client";
import { NotImplementedError } from "../../errors";

/**
 * Revokes every session and refresh-token family of the user and records still-valid access
 * token `jti`s, in the caller's transaction (SEC-24).
 */
export async function revokeUserAuthState(
  _tx: Transaction,
  _userId: string
): Promise<{ revokedSessions: number; revokedRefreshFamilies: number }> {
  throw new NotImplementedError("revokeUserAuthState (lot L2)");
}
