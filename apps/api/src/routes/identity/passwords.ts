// Password recovery and change (P4, SEC-25), lot L1. The reset link carries the token in the URL
// fragment of the public origin (SEC-01: never rebuilt from the request); the page posts it back
// in the JSON body.
import { PasswordChangeSchema, PasswordForgotSchema, PasswordResetSchema } from "@neotamia/ntauth-contracts";
import { DomainError, transactWithEmail, withTransaction } from "@neotamia/ntauth-database";
import {
  changePassword,
  completePasswordReset,
  requestPasswordReset,
} from "@neotamia/ntauth-database/repositories/identity";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";
import { passwordHasher } from "./support";

/**
 * `forgot` answers no sooner than this, whether the account exists or not, so its timing does not
 * reveal accounts (SEC-25). Well above the cost of the existing-account path (one transaction).
 */
export const FORGOT_PASSWORD_MIN_DURATION_MS = 400;

export function passwordRoutes(deps: RouteDependencies) {
  const { db, guards, clock, keyring, publicOrigin, logger } = deps;
  const hasher = passwordHasher(deps.auth);
  const resetUrl = (token: string) => `${publicOrigin}/reset-password#token=${token}`;

  return new Elysia({ name: "ntauth.routes.identity.passwords" })
    .post(
      "/password/forgot",
      { body: PasswordForgotSchema, response: { 204: Type.Void() }, detail: routeAccess("Public") },
      async ({ request, body, status }) => {
        const started = performance.now();
        const requestId = requestIdOf(request);
        try {
          await transactWithEmail(db, keyring, (tx, outbox) =>
            requestPasswordReset(tx, outbox, { email: body.email, resetUrl }, { now: clock.now(), requestId })
          );
        } catch (error) {
          // Same answer on failure too: an error must not reveal that the account exists.
          logger.error("password.forgot_failed", {
            requestId,
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        }
        const remaining = FORGOT_PASSWORD_MIN_DURATION_MS - (performance.now() - started);
        if (remaining > 0) await Bun.sleep(remaining);
        return status(204, undefined);
      }
    )
    .post(
      "/password/reset",
      { body: PasswordResetSchema, response: { 204: Type.Void() }, detail: routeAccess("Public") },
      async ({ request, body, status }) => {
        // Hash first: the row lock is then held only for the writes.
        const passwordHash = await hasher.hash(body.password);
        await withTransaction(db, tx =>
          completePasswordReset(
            tx,
            { token: body.token, passwordHash },
            { now: clock.now(), requestId: requestIdOf(request) }
          )
        );
        return status(204, undefined);
      }
    )
    .post(
      "/password/change",
      { body: PasswordChangeSchema, response: { 204: Type.Void() }, detail: routeAccess("Session") },
      async ({ request, body, status }) => {
        const actor = await guards.requireSession(request);
        const newPasswordHash = await hasher.hash(body.newPassword);
        const result = await withTransaction(db, tx =>
          changePassword(
            tx,
            {
              userId: actor.userId,
              sessionId: actor.sessionId,
              currentPassword: body.currentPassword,
              newPasswordHash,
              verifyPassword: hasher.verify,
            },
            { now: clock.now(), requestId: requestIdOf(request) }
          )
        );
        if (!result.ok) throw new DomainError(result.code);
        return status(204, undefined);
      }
    );
}
