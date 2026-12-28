import { safeRequestId } from "./observability";
import { verifyPassword } from "better-auth/crypto";
import { and, eq } from "drizzle-orm";
import { Elysia } from "elysia";

import {
  account,
  beginMfaEnrollment,
  enforcePlatformAdminMfa,
  InvalidMfaChallengeError,
  mfaEnrollments,
  MfaEnrollmentRequiredError,
  MfaLockedError,
  platformRoleAssignments,
  session,
  verifyMfaEnrollment,
  type DatabaseConnection,
} from "@neotamia/db";

import type { createAuth } from "./auth/auth";
import type { PasswordGuard } from "./rate-limit";

type Auth = ReturnType<typeof createAuth>;

function problem(status: number, code: string, title: string) {
  return new Response(JSON.stringify({ code, status, title, type: `urn:ntauth:error:${code}` }), {
    headers: { "content-type": "application/problem+json" },
    status,
  });
}

export function mfaProblem(error: unknown) {
  if (error instanceof MfaEnrollmentRequiredError)
    return new Response(
      JSON.stringify({
        code: "mfa_enrollment_required",
        status: 428,
        title: "TOTP enrollment required",
        type: "urn:ntauth:error:mfa_enrollment_required",
      }),
      { headers: { "content-type": "application/problem+json" }, status: 428 },
    );
  if (error instanceof InvalidMfaChallengeError)
    return new Response(
      JSON.stringify({
        code: "invalid_mfa_challenge",
        status: 403,
        title: "TOTP challenge required",
        type: "urn:ntauth:error:invalid_mfa_challenge",
      }),
      { headers: { "content-type": "application/problem+json" }, status: 403 },
    );
  if (error instanceof MfaLockedError) {
    const retryAfter = error.lockedUntil
      ? Math.max(1, Math.ceil((error.lockedUntil.getTime() - Date.now()) / 1_000))
      : 900;
    return new Response(
      JSON.stringify({
        code: "mfa_locked",
        status: 429,
        title: "TOTP temporarily locked due to too many failed attempts",
        type: "urn:ntauth:error:mfa_locked",
      }),
      {
        headers: { "content-type": "application/problem+json", "retry-after": String(retryAfter) },
        status: 429,
      },
    );
  }
  return undefined;
}

export async function enforceRequestMfa(
  database: DatabaseConnection,
  applicationSecret: string,
  request: Request,
  actor: { requestId: string; sessionId: string; userId: string },
) {
  await enforcePlatformAdminMfa(database, {
    applicationSecret,
    code: request.headers.get("x-ntauth-totp") ?? undefined,
    requestId: actor.requestId,
    sessionId: actor.sessionId,
    userId: actor.userId,
  });
}

export function createMfaRoutes(options: {
  applicationSecret: string;
  auth: Auth;
  database: DatabaseConnection;
  passwordGuard?: PasswordGuard;
}) {
  return new Elysia({ prefix: "/api/v1/mfa" })
    .get("/status", async ({ request }) => {
      const current = await options.auth.api.getSession({ headers: request.headers });
      if (!current) return problem(401, "authentication_required", "Authentication required");

      const [role] = await options.database.db
        .select({ userId: platformRoleAssignments.userId })
        .from(platformRoleAssignments)
        .where(eq(platformRoleAssignments.userId, current.user.id))
        .limit(1);
      if (!role) return problem(403, "forbidden", "MFA enrollment not permitted");

      const [enrollment] = await options.database.db
        .select({ verifiedAt: mfaEnrollments.verifiedAt })
        .from(mfaEnrollments)
        .where(eq(mfaEnrollments.userId, current.user.id))
        .limit(1);
      const [activeSession] = await options.database.db
        .select({ mfaVerifiedUntil: session.mfaVerifiedUntil })
        .from(session)
        .where(and(eq(session.id, current.session.id), eq(session.userId, current.user.id)))
        .limit(1);
      const now = new Date();
      return Response.json({
        elevatedUntil:
          activeSession?.mfaVerifiedUntil && activeSession.mfaVerifiedUntil > now
            ? activeSession.mfaVerifiedUntil.toISOString()
            : null,
        status: !enrollment ? "not_enrolled" : enrollment.verifiedAt ? "verified" : "pending",
      });
    })
    .post("/enroll", async ({ body, request }) => {
      const current = await options.auth.api.getSession({ headers: request.headers });
      if (!current) return problem(401, "authentication_required", "Authentication required");
      const input =
        body && typeof body === "object" ? (body as Record<string, unknown>) : undefined;
      if (typeof input?.password !== "string")
        return problem(400, "invalid_request", "Password is required");

      // H-01: per-user password guard — prevents brute-force of the current
      // password by a stolen session cookie.
      if (options.passwordGuard) {
        const guard = await options.passwordGuard.check(current.user.id);
        if (!guard.allowed) {
          return new Response(
            JSON.stringify({
              code: "password_guard_locked",
              status: 429,
              title: "Too many failed password attempts",
              type: "urn:ntauth:error:password_guard_locked",
            }),
            {
              headers: {
                "content-type": "application/problem+json",
                "retry-after": String(guard.retryAfter),
              },
              status: 429,
            },
          );
        }
      }

      const [credential] = await options.database.db
        .select({ password: account.password })
        .from(account)
        .where(and(eq(account.userId, current.user.id), eq(account.providerId, "credential")))
        .limit(1);
      if (
        !credential?.password ||
        !(await verifyPassword({ hash: credential.password, password: input.password }))
      ) {
        // H-01: record the failed password attempt
        await options.passwordGuard?.recordFailure(current.user.id);
        return problem(403, "invalid_current_password", "Current password is invalid");
      }
      // Success: clear any accumulated failures
      await options.passwordGuard?.clear(current.user.id);
      const result = await beginMfaEnrollment(options.database, {
        applicationSecret: options.applicationSecret,
        currentCode: request.headers.get("x-ntauth-totp") ?? undefined,
        issuer: "NTAuth",
        requestId: safeRequestId(request.headers.get("x-request-id")),
        userId: current.user.id,
      });
      if (result.kind === "not_platform_admin")
        return problem(403, "forbidden", "MFA enrollment not permitted");
      if (result.kind === "current_code_required")
        return problem(
          428,
          "mfa_replacement_requires_current_code",
          "Current TOTP code required to replace existing factor",
        );
      if (result.kind === "invalid_current_code")
        return problem(
          403,
          "invalid_mfa_challenge",
          "Current TOTP code is invalid or already used",
        );
      if (result.kind === "locked") {
        const retryAfter = result.lockedUntil
          ? Math.max(1, Math.ceil((result.lockedUntil.getTime() - Date.now()) / 1_000))
          : 900;
        return new Response(
          JSON.stringify({
            code: "mfa_locked",
            status: 429,
            title: "TOTP temporarily locked due to too many failed attempts",
            type: "urn:ntauth:error:mfa_locked",
          }),
          {
            headers: {
              "content-type": "application/problem+json",
              "retry-after": String(retryAfter),
            },
            status: 429,
          },
        );
      }
      return Response.json({ totpURI: result.totpURI });
    })
    .post("/verify", async ({ body, request }) => {
      const current = await options.auth.api.getSession({ headers: request.headers });
      if (!current) return problem(401, "authentication_required", "Authentication required");
      const input =
        body && typeof body === "object" ? (body as Record<string, unknown>) : undefined;
      if (typeof input?.code !== "string" || !/^\d{6}$/.test(input.code))
        return problem(400, "invalid_mfa_challenge", "A six-digit TOTP code is required");
      try {
        await verifyMfaEnrollment(options.database, {
          applicationSecret: options.applicationSecret,
          code: input.code,
          requestId: safeRequestId(request.headers.get("x-request-id")),
          sessionId: current.session.id,
          userId: current.user.id,
        });
        return Response.json({ status: "verified" });
      } catch (error) {
        return mfaProblem(error) ?? new Response(null, { status: 400 });
      }
    });
}
