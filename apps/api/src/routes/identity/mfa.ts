// MFA routes (P2, SEC-03, SEC-04, SEC-26), lot L1. `/mfa/challenge` is the only place a TOTP code
// is accepted: no header or other route evaluates codes (v1 `X-NTAuth-TOTP` is gone, F4).
import {
  ApiProblemSchema,
  MfaCodeSchema,
  MfaElevationSchema,
  MfaEnrollmentStartSchema,
  MfaEnrollmentStartedSchema,
  MfaResetParamsSchema,
  MfaStatusSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError, transactWithEmail, withTransaction } from "@neotamia/ntauth-database";
import {
  elevateSession,
  getMfaSummary,
  resetMfa,
  startMfaEnrollment,
  verifyMfaEnrollment,
} from "@neotamia/ntauth-database/repositories/identity";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";
import { passwordHasher, refusalProblem } from "./support";

/** Refusals the MFA routes return themselves (after committing counters and audit). */
const MfaRefusals = { 403: ApiProblemSchema, 428: ApiProblemSchema, 429: ApiProblemSchema };

export function mfaRoutes(deps: RouteDependencies) {
  const { db, guards, clock, keyring } = deps;
  const hasher = passwordHasher(deps.auth);

  return new Elysia({ name: "ntauth.routes.identity.mfa" })
    .get("/mfa/status", { response: { 200: MfaStatusSchema }, detail: routeAccess("Session") }, async ({ request }) => {
      const actor = await guards.requireSession(request);
      const summary = await getMfaSummary(db, actor.userId, clock.now());
      return {
        state: summary.state,
        // D3: mandatory for platform administrators only.
        required: actor.platformAdmin,
        enrolledAt: summary.verifiedAt,
        elevatedUntil: guards.isElevated(actor) ? actor.elevatedUntil : null,
        lockedUntil: summary.lockedUntil,
      };
    })
    .post(
      "/mfa/enrollment",
      {
        body: MfaEnrollmentStartSchema,
        response: { 201: MfaEnrollmentStartedSchema, ...MfaRefusals },
        detail: routeAccess("Session"),
      },
      async ({ request, body, set, status }) => {
        const actor = await guards.requireSession(request);
        const now = clock.now();
        const requestId = requestIdOf(request);
        const result = await withTransaction(db, tx =>
          startMfaEnrollment(
            tx,
            {
              userId: actor.userId,
              elevated: guards.isElevated(actor),
              password: body.password,
              verifyPassword: hasher.verify,
            },
            { keyring, now, requestId }
          )
        );
        if (!result.ok) return refusalProblem(requestId, result, set, now);
        return status(201, result.started);
      }
    )
    .post(
      "/mfa/enrollment/verify",
      {
        body: MfaCodeSchema,
        response: { 200: MfaElevationSchema, ...MfaRefusals },
        detail: routeAccess("Session"),
      },
      async ({ request, body, set, status }) => {
        const actor = await guards.requireSession(request);
        const now = clock.now();
        const requestId = requestIdOf(request);
        const result = await transactWithEmail(db, keyring, (tx, outbox) =>
          verifyMfaEnrollment(
            tx,
            outbox,
            { userId: actor.userId, sessionId: actor.sessionId, code: body.code },
            { keyring, now, requestId }
          )
        );
        if (!result.ok) return refusalProblem(requestId, result, set, now);
        return status(200, { elevatedUntil: result.elevatedUntil });
      }
    )
    .post(
      "/mfa/challenge",
      {
        body: MfaCodeSchema,
        response: { 200: MfaElevationSchema, ...MfaRefusals },
        detail: routeAccess("Session"),
      },
      async ({ request, body, set, status }) => {
        const actor = await guards.requireSession(request);
        const now = clock.now();
        const requestId = requestIdOf(request);
        const result = await withTransaction(db, tx =>
          elevateSession(
            tx,
            { userId: actor.userId, sessionId: actor.sessionId, code: body.code },
            { keyring, now, requestId }
          )
        );
        if (!result.ok) return refusalProblem(requestId, result, set, now);
        return status(200, { elevatedUntil: result.elevatedUntil });
      }
    )
    .delete(
      "/users/:userId/mfa",
      { params: MfaResetParamsSchema, response: { 204: Type.Void() }, detail: routeAccess("PA") },
      async ({ request, params, status }) => {
        const actor = await guards.requirePlatformAdmin(request);
        // Never on oneself: a stolen elevated session must not be able to drop the factor (SEC-03).
        if (params.userId === actor.userId) throw new DomainError("SELF_MODIFICATION_FORBIDDEN");
        await transactWithEmail(db, keyring, (tx, outbox) =>
          resetMfa(
            tx,
            outbox,
            { targetUserId: params.userId, actor: { type: "user", userId: actor.userId }, via: "api" },
            { now: clock.now(), requestId: requestIdOf(request) }
          )
        );
        return status(204, undefined);
      }
    );
}
