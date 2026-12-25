// Password recovery and change (P4, SEC-25), ported from v1 `passwords.ts`. Tokens are 32 random
// bytes in base64url, only their SHA-256 is stored, and the link carries them in the URL fragment.
// Hashing and verification come from Better Auth through the caller, so this package never
// depends on it and never sees a plain password it does not need.
import { createHash, randomBytes } from "node:crypto";
import { and, eq, gt, isNull, ne, or, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import { bumpAuthGeneration } from "../../auth-generation";
import type { Transaction } from "../../client";
import { DomainError } from "../../errors";
import type { Outbox } from "../../outbox";
import { account, session, user } from "../../schema/auth";
import { oauthRefreshToken } from "../../schema/oauth";
import { passwordResetRequests } from "../../schema/organizations";

export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

export function generateOpaqueToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashOpaqueToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export interface IdentityContext {
  now: Date;
  requestId: string;
}

/**
 * `POST /password/forgot`: for an active, verified account, invalidates its previous links, stores a
 * new token hash and queues the email in the same transaction. Unknown or inactive accounts get the
 * same (empty) result; the route equalises the response time.
 */
export async function requestPasswordReset(
  tx: Transaction,
  outbox: Outbox,
  input: { email: string; resetUrl: (token: string) => string },
  context: IdentityContext
): Promise<void> {
  const email = input.email.trim().toLowerCase();
  const [identity] = await tx
    .select({ id: user.id, email: user.email })
    .from(user)
    .where(and(eq(user.email, email), eq(user.status, "active"), eq(user.emailVerified, true)))
    .for("update");
  if (!identity) return;

  await tx
    .update(passwordResetRequests)
    .set({ usedAt: context.now })
    .where(and(eq(passwordResetRequests.userId, identity.id), isNull(passwordResetRequests.usedAt)));
  const token = generateOpaqueToken();
  const expiresAt = new Date(context.now.getTime() + PASSWORD_RESET_TTL_MS);
  const [reset] = await tx
    .insert(passwordResetRequests)
    .values({ userId: identity.id, tokenHash: hashOpaqueToken(token), expiresAt, createdAt: context.now })
    .returning({ id: passwordResetRequests.id });
  if (!reset) throw new Error("Password reset insert returned no row");
  await outbox.enqueueEmail({
    template: "email.password_reset",
    to: identity.email,
    variables: { resetUrl: input.resetUrl(token), expiresAt: expiresAt.toISOString() },
    deduplicationKey: `password-reset:${reset.id}`,
  });
  await recordAudit(tx, {
    action: "password.reset_requested",
    outcome: "success",
    actor: { type: "system" },
    requestId: context.requestId,
    resourceType: "user",
    resourceId: identity.id,
  });
}

/**
 * `POST /password/reset`: one use, 30 minutes, active account only; replaces the credential and
 * deletes every session of the user. Any invalid case answers the same `PASSWORD_RESET_INVALID`.
 */
export async function completePasswordReset(
  tx: Transaction,
  input: { token: string; passwordHash: string },
  context: IdentityContext
): Promise<{ userId: string; revokedSessions: number }> {
  const [reset] = await tx
    .select({ id: passwordResetRequests.id, userId: passwordResetRequests.userId, status: user.status })
    .from(passwordResetRequests)
    .innerJoin(user, eq(user.id, passwordResetRequests.userId))
    .where(
      and(
        eq(passwordResetRequests.tokenHash, hashOpaqueToken(input.token)),
        isNull(passwordResetRequests.usedAt),
        gt(passwordResetRequests.expiresAt, context.now)
      )
    )
    .for("update", { of: passwordResetRequests });
  if (!reset || reset.status !== "active") throw new DomainError("PASSWORD_RESET_INVALID");

  await tx.update(passwordResetRequests).set({ usedAt: context.now }).where(eq(passwordResetRequests.id, reset.id));
  await setCredentialPassword(tx, reset.userId, input.passwordHash, context.now);
  const revokedRefreshTokens = await revokeRefreshTokens(tx, reset.userId, context.now);
  const revoked = await tx.delete(session).where(eq(session.userId, reset.userId)).returning({ id: session.id });
  await recordAudit(tx, {
    action: "password.reset",
    outcome: "success",
    actor: { type: "user", userId: reset.userId },
    requestId: context.requestId,
    resourceType: "user",
    resourceId: reset.userId,
    metadata: { revokedSessions: revoked.length, revokedRefreshTokens },
  });
  return { userId: reset.userId, revokedSessions: revoked.length };
}

/**
 * `POST /password/change`: checks the current password under a row lock, stores the new hash and
 * deletes the user's other sessions. A wrong current password is audited and returned, not thrown,
 * so the denial is kept.
 */
export async function changePassword(
  tx: Transaction,
  input: {
    userId: string;
    sessionId: string;
    currentPassword: string;
    newPasswordHash: string;
    verifyPassword: (input: { hash: string; password: string }) => Promise<boolean>;
  },
  context: IdentityContext
): Promise<{ ok: true; revokedSessions: number } | { ok: false; code: "CURRENT_PASSWORD_INVALID" }> {
  const [credential] = await tx
    .select({ password: account.password })
    .from(account)
    .where(and(eq(account.userId, input.userId), eq(account.providerId, "credential")))
    .for("update");
  const audit = { actor: { type: "user" as const, userId: input.userId }, requestId: context.requestId };
  if (
    !credential?.password ||
    !(await input.verifyPassword({ hash: credential.password, password: input.currentPassword }))
  ) {
    await recordAudit(tx, {
      ...audit,
      action: "password.changed",
      outcome: "denied",
      resourceType: "user",
      resourceId: input.userId,
      metadata: { reason: "current_password_invalid" },
    });
    return { ok: false, code: "CURRENT_PASSWORD_INVALID" };
  }
  await setCredentialPassword(tx, input.userId, input.newPasswordHash, context.now);
  const revokedRefreshTokens = await revokeRefreshTokens(tx, input.userId, context.now, input.sessionId);
  const revoked = await tx
    .delete(session)
    .where(and(eq(session.userId, input.userId), ne(session.id, input.sessionId)))
    .returning({ id: session.id });
  await recordAudit(tx, {
    ...audit,
    action: "password.changed",
    outcome: "success",
    resourceType: "user",
    resourceId: input.userId,
    metadata: { revokedSessions: revoked.length, revokedRefreshTokens },
  });
  return { ok: true, revokedSessions: revoked.length };
}

/**
 * Revokes the user's live OAuth refresh tokens, except the session-bound ones of `keepSessionId`:
 * an `offline_access` family outlives sessions, so it goes even when issued in the kept session.
 * They must go before the sessions: deleting a session only nulls `session_id` on its refresh
 * tokens. Access tokens expire within 15 minutes and are rechecked against the session or the
 * offline family (lot L4).
 */
async function revokeRefreshTokens(tx: Transaction, userId: string, now: Date, keepSessionId?: string) {
  // First: a rotation in flight then drops the token it mints (V2-04).
  await bumpAuthGeneration(tx, userId);
  const live = and(eq(oauthRefreshToken.userId, userId), isNull(oauthRefreshToken.revoked));
  const offline = sql`'offline_access' = any(${oauthRefreshToken.scopes})`;
  const scope = keepSessionId
    ? and(live, or(isNull(oauthRefreshToken.sessionId), ne(oauthRefreshToken.sessionId, keepSessionId), offline))
    : live;
  const rows = await tx
    .update(oauthRefreshToken)
    .set({ revoked: now })
    .where(scope)
    .returning({ id: oauthRefreshToken.id });
  return rows.length;
}

/** Updates the credential account, or creates it for a user who never had a password. */
async function setCredentialPassword(tx: Transaction, userId: string, passwordHash: string, now: Date) {
  const updated = await tx
    .update(account)
    .set({ password: passwordHash, updatedAt: now })
    .where(and(eq(account.userId, userId), eq(account.providerId, "credential")))
    .returning({ id: account.id });
  if (updated.length > 0) return;
  await tx.insert(account).values({
    id: crypto.randomUUID(),
    accountId: userId,
    providerId: "credential",
    userId,
    password: passwordHash,
  });
}
