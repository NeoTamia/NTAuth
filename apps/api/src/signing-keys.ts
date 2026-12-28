import { safeRequestId } from "./observability";
import { desc, eq, notInArray, and } from "drizzle-orm";
import { Elysia } from "elysia";

import { auditEvents, jwks, platformRoleAssignments, type DatabaseConnection } from "@neotamia/db";

import type { createAuth } from "./auth/auth";
import { SIGNING_KEY_GRACE_SECONDS } from "./auth/signing-key-policy";
import { enforceRequestMfa, mfaProblem } from "./mfa";

type Auth = ReturnType<typeof createAuth>;

function problem(status: number, code: string, title: string) {
  return new Response(JSON.stringify({ code, status, title, type: `urn:ntauth:error:${code}` }), {
    headers: { "content-type": "application/problem+json" },
    status,
  });
}

export function createSigningKeyRoutes(options: {
  applicationSecret: string;
  auth: Auth;
  database: DatabaseConnection;
}) {
  return new Elysia({ prefix: "/api/v1/oauth/signing-keys" }).post(
    "/rotate",
    async ({ body, request }) => {
      const requestId = safeRequestId(request.headers.get("x-request-id"));
      const current = await options.auth.api.getSession({ headers: request.headers });
      if (!current) return problem(401, "authentication_required", "Authentication required");

      // Explicit platform_admin check — enforceRequestMfa returns "not_required" for non-admins
      const [adminRole] = await options.database.db
        .select({ userId: platformRoleAssignments.userId })
        .from(platformRoleAssignments)
        .where(
          and(
            eq(platformRoleAssignments.userId, current.user.id),
            eq(platformRoleAssignments.role, "platform_admin"),
          ),
        )
        .limit(1);
      if (!adminRole) {
        await options.database.db.insert(auditEvents).values({
          action: "oauth.signing-key.rotate",
          actorUserId: current.user.id,
          metadata: { reason: "missing_platform_admin_role" },
          outcome: "denied",
          requestId,
          resourceType: "oauth_signing_key",
        });
        return problem(403, "forbidden", "Platform admin role required");
      }

      try {
        await enforceRequestMfa(options.database, options.applicationSecret, request, {
          requestId,
          sessionId: current.session.id,
          userId: current.user.id,
        });
      } catch (error) {
        return mfaProblem(error) ?? problem(403, "forbidden", "Signing-key rotation denied");
      }
      const input =
        body && typeof body === "object" ? (body as Record<string, unknown>) : undefined;
      if (input?.reason !== "emergency")
        return problem(400, "invalid_request", "Emergency rotation reason is required");

      const existingKeys = await options.database.db
        .select()
        .from(jwks)
        .orderBy(desc(jwks.createdAt));
      const [previous] = existingKeys;
      if (!previous) return problem(409, "signing_key_missing", "No signing key to rotate");

      // F-01/F-10: Expire the old key FIRST so signJWT mints a new one
      // (better-auth 1.6.26 reuses any live key). Then confirm the new key
      // exists, and only THEN restore the grace period on the old key.
      // If signJWT fails, the old key stays expired (fail-closed) rather than
      // leaving both keys valid (fail-open).
      const now = new Date();
      await options.database.db
        .update(jwks)
        .set({ expiresAt: now })
        .where(eq(jwks.id, previous.id));

      const issuedAt = Math.floor(now.getTime() / 1000);
      let next: typeof jwks.$inferSelect | undefined;
      try {
        await options.auth.api.signJWT({
          body: {
            payload: {
              exp: issuedAt + 60,
              iat: issuedAt,
              jti: `rotation:${crypto.randomUUID()}`,
              sub: "ntauth-key-rotation",
            },
          },
        });
        [next] = await options.database.db
          .select()
          .from(jwks)
          .where(
            notInArray(
              jwks.id,
              existingKeys.map((key) => key.id),
            ),
          )
          .orderBy(desc(jwks.createdAt))
          .limit(1);
        if (!next) throw new Error("Signing key generation failed");
      } catch {
        // Old key stays expired — fail closed. A compromised key must not
        // remain valid just because rotation failed.
        await options.database.db.insert(auditEvents).values({
          action: "oauth.signing-key.rotate",
          actorUserId: current.user.id,
          metadata: { mode: "emergency", previousKid: previous.id },
          outcome: "denied",
          requestId,
          resourceId: previous.id,
          resourceType: "oauth_signing_key",
        });
        return problem(500, "signing_key_rotation_failed", "Signing-key rotation failed");
      }

      // New key confirmed — restore grace period on the old key for clock-skew
      // tolerance. F-11: grace must exceed the access-token lifetime.
      const graceExpiresAt = new Date(Date.now() + SIGNING_KEY_GRACE_SECONDS * 1_000);
      await options.database.db
        .update(jwks)
        .set({ expiresAt: graceExpiresAt })
        .where(eq(jwks.id, previous.id));

      await options.database.db.insert(auditEvents).values({
        action: "oauth.signing-key.rotate",
        actorUserId: current.user.id,
        metadata: { mode: "emergency", nextKid: next.id, previousKid: previous.id },
        outcome: "success",
        requestId,
        resourceId: next.id,
        resourceType: "oauth_signing_key",
      });
      return Response.json({ currentKid: next.id, previousKid: previous.id });
    },
  );
}
