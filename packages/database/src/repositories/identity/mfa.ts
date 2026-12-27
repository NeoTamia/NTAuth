// MFA TOTP of lot L1 (spec 1.2, SEC-03, SEC-04, SEC-15). Every function runs in the caller's
// transaction and locks the user's `mfa_enrollments` row first (`select ... for update`), so
// concurrent challenges, enrollments and resets of one user are serialized, whatever the session.
// Refusals that must survive (failed attempts, lock, audit) are returned instead of thrown: a thrown
// error would roll the counters back. The route turns them into problems after the commit.
import type { MfaState } from "@neotamia/ntauth-contracts";
import { and, eq, ne } from "drizzle-orm";
import { recordAudit, type AuditActor } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import type { Keyring } from "../../keyring";
import type { Outbox } from "../../outbox";
import { account, session, user } from "../../schema/auth";
import { mfaEnrollments } from "../../schema/organizations";
import { generateTotpSecret, matchingTotpCounter, otpauthUri } from "./totp";

export const MFA_ELEVATION_MS = 10 * 60 * 1000;
export const MFA_PENDING_ENROLLMENT_MS = 10 * 60 * 1000;
export const MFA_LOCK_MS = 15 * 60 * 1000;
export const MFA_MAX_FAILED_ATTEMPTS = 5;
export const TOTP_ISSUER = "NTAuth";

export interface MfaContext {
  keyring: Keyring;
  now: Date;
  /** Server request ID (SEC-06), or a random UUID for the operator CLI. */
  requestId: string;
}

export type MfaRefusal =
  | { ok: false; code: "MFA_ENROLLMENT_REQUIRED" | "MFA_CHALLENGE_INVALID" | "MFA_CHALLENGE_REQUIRED" }
  | { ok: false; code: "CURRENT_PASSWORD_INVALID" }
  | { ok: false; code: "MFA_LOCKED"; lockedUntil: Date };

export type MfaElevationResult = { ok: true; elevatedUntil: Date } | MfaRefusal;

type EnrollmentRow = typeof mfaEnrollments.$inferSelect;

async function lockEnrollment(tx: Transaction, userId: string): Promise<EnrollmentRow | undefined> {
  const [row] = await tx.select().from(mfaEnrollments).where(eq(mfaEnrollments.userId, userId)).for("update");
  return row;
}

function activeLock(row: EnrollmentRow | undefined, now: Date): Date | undefined {
  return row?.lockedUntil && row.lockedUntil.getTime() > now.getTime() ? row.lockedUntil : undefined;
}

const userActor = (userId: string): AuditActor => ({ type: "user", userId });

/**
 * Counts one failed code for the user (all sessions share the counter). From the fifth failure on,
 * every failure (re)starts a 15-minute lock: after a lock expires an attacker gets one more try per
 * lock, never a fresh batch of five.
 */
async function recordFailedCode(
  tx: Transaction,
  row: EnrollmentRow,
  context: MfaContext,
  audit: { action: "mfa.challenge" | "mfa.enrollment.verified"; reason: string }
): Promise<MfaRefusal> {
  const failedAttempts = row.failedAttempts + 1;
  const lockedUntil =
    failedAttempts >= MFA_MAX_FAILED_ATTEMPTS ? new Date(context.now.getTime() + MFA_LOCK_MS) : undefined;
  await tx
    .update(mfaEnrollments)
    .set({ failedAttempts, ...(lockedUntil ? { lockedUntil } : {}), updatedAt: context.now })
    .where(eq(mfaEnrollments.userId, row.userId));
  await recordAudit(tx, {
    action: audit.action,
    outcome: "denied",
    actor: userActor(row.userId),
    requestId: context.requestId,
    resourceType: "user",
    resourceId: row.userId,
    metadata: { reason: audit.reason, failedAttempts },
  });
  if (!lockedUntil) return { ok: false, code: "MFA_CHALLENGE_INVALID" };
  await recordAudit(tx, {
    action: "mfa.locked",
    outcome: "success",
    actor: { type: "system" },
    requestId: context.requestId,
    resourceType: "user",
    resourceId: row.userId,
    metadata: { lockedUntil: lockedUntil.toISOString(), failedAttempts },
  });
  return { ok: false, code: "MFA_LOCKED", lockedUntil };
}

async function refuseLocked(
  tx: Transaction,
  userId: string,
  lockedUntil: Date,
  context: MfaContext,
  action: "mfa.challenge" | "mfa.enrollment.verified"
): Promise<MfaRefusal> {
  await recordAudit(tx, {
    action,
    outcome: "denied",
    actor: userActor(userId),
    requestId: context.requestId,
    resourceType: "user",
    resourceId: userId,
    metadata: { reason: "locked" },
  });
  return { ok: false, code: "MFA_LOCKED", lockedUntil };
}

async function elevate(tx: Transaction, input: { userId: string; sessionId: string }, now: Date): Promise<Date> {
  const elevatedUntil = new Date(now.getTime() + MFA_ELEVATION_MS);
  await tx
    .update(session)
    .set({ mfaVerifiedUntil: elevatedUntil })
    .where(and(eq(session.id, input.sessionId), eq(session.userId, input.userId)));
  return elevatedUntil;
}

/**
 * `POST /mfa/challenge` (P2, SEC-04): checks a code of the verified secret and elevates this
 * session for 10 minutes. The code must belong to the current or previous step and to a step
 * above `last_used_counter`, so a code works once across every session. While the account is
 * locked the code is not evaluated at all.
 */
export async function elevateSession(
  tx: Transaction,
  input: { userId: string; sessionId: string; code: string },
  context: MfaContext
): Promise<MfaElevationResult> {
  const row = await lockEnrollment(tx, input.userId);
  if (!row?.encryptedSecret || !row.verifiedAt) return { ok: false, code: "MFA_ENROLLMENT_REQUIRED" };
  const lockedUntil = activeLock(row, context.now);
  if (lockedUntil) return refuseLocked(tx, input.userId, lockedUntil, context, "mfa.challenge");

  const secret = context.keyring.decrypt("totp", row.encryptedSecret);
  const counter = matchingTotpCounter(secret, input.code, context.now);
  if (counter === undefined || (row.lastUsedCounter !== null && counter <= row.lastUsedCounter)) {
    return recordFailedCode(tx, row, context, {
      action: "mfa.challenge",
      reason: counter === undefined ? "invalid_code" : "replayed_code",
    });
  }
  await tx
    .update(mfaEnrollments)
    .set({ lastUsedCounter: counter, failedAttempts: 0, lockedUntil: null, updatedAt: context.now })
    .where(eq(mfaEnrollments.userId, input.userId));
  const elevatedUntil = await elevate(tx, input, context.now);
  await recordAudit(tx, {
    action: "mfa.challenge",
    outcome: "success",
    actor: userActor(input.userId),
    requestId: context.requestId,
    resourceType: "session",
    resourceId: input.sessionId,
  });
  return { ok: true, elevatedUntil };
}

export interface MfaEnrollmentStart {
  otpauthUri: string;
  secret: string;
  expiresAt: Date;
}

/**
 * `POST /mfa/enrollment` (SEC-03). Replacing a verified enrollment needs a live elevation of this
 * session, checked before the password so a stolen session learns nothing about the password. The
 * new secret only goes to `pending_encrypted_secret`: the verified one stays the only valid secret
 * until `/mfa/enrollment/verify` succeeds.
 */
export async function startMfaEnrollment(
  tx: Transaction,
  input: {
    userId: string;
    /** Whether this session holds a live MFA elevation (guards.isElevated). */
    elevated: boolean;
    password: string;
    verifyPassword: (input: { hash: string; password: string }) => Promise<boolean>;
  },
  context: MfaContext
): Promise<{ ok: true; started: MfaEnrollmentStart } | MfaRefusal> {
  const row = await lockEnrollment(tx, input.userId);
  const replacing = Boolean(row?.verifiedAt);
  const deny = async (reason: string) =>
    recordAudit(tx, {
      action: "mfa.enrollment.started",
      outcome: "denied",
      actor: userActor(input.userId),
      requestId: context.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { replacing, reason },
    });

  if (replacing && !input.elevated) {
    await deny("elevation_required");
    return { ok: false, code: "MFA_CHALLENGE_REQUIRED" };
  }
  const [identity] = await tx
    .select({ email: user.email, passwordHash: account.password })
    .from(user)
    .leftJoin(account, and(eq(account.userId, user.id), eq(account.providerId, "credential")))
    .where(eq(user.id, input.userId));
  if (
    !identity?.passwordHash ||
    !(await input.verifyPassword({ hash: identity.passwordHash, password: input.password }))
  ) {
    await deny("password_invalid");
    return { ok: false, code: "CURRENT_PASSWORD_INVALID" };
  }

  const secret = generateTotpSecret();
  const expiresAt = new Date(context.now.getTime() + MFA_PENDING_ENROLLMENT_MS);
  const pending = {
    pendingEncryptedSecret: context.keyring.encrypt("totp", secret),
    pendingExpiresAt: expiresAt,
    updatedAt: context.now,
  };
  await tx
    .insert(mfaEnrollments)
    .values({ userId: input.userId, ...pending })
    .onConflictDoUpdate({ target: mfaEnrollments.userId, set: pending });
  await recordAudit(tx, {
    action: "mfa.enrollment.started",
    outcome: "success",
    actor: userActor(input.userId),
    requestId: context.requestId,
    resourceType: "user",
    resourceId: input.userId,
    metadata: { replacing },
  });
  return {
    ok: true,
    started: {
      otpauthUri: otpauthUri({ issuer: TOTP_ISSUER, accountName: identity.email, secret }),
      secret,
      expiresAt,
    },
  };
}

/**
 * `POST /mfa/enrollment/verify` (SEC-03): a code of the pending secret swaps it in, resets the
 * replay counter and the failures, clears the elevations of the user's other sessions, elevates
 * this one (the user just proved the new factor), notifies by email and audits. Failures count
 * towards the same lock as challenges (SEC-04).
 */
export async function verifyMfaEnrollment(
  tx: Transaction,
  outbox: Outbox,
  input: { userId: string; sessionId: string; code: string },
  context: MfaContext
): Promise<MfaElevationResult> {
  const row = await lockEnrollment(tx, input.userId);
  const lockedUntil = activeLock(row, context.now);
  if (row && lockedUntil) return refuseLocked(tx, input.userId, lockedUntil, context, "mfa.enrollment.verified");
  if (!row?.pendingEncryptedSecret || !row.pendingExpiresAt || row.pendingExpiresAt <= context.now) {
    // No code is evaluated without a live pending secret, so nothing counts as a guess.
    await recordAudit(tx, {
      action: "mfa.enrollment.verified",
      outcome: "denied",
      actor: userActor(input.userId),
      requestId: context.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { reason: "no_pending_enrollment" },
    });
    return { ok: false, code: "MFA_CHALLENGE_INVALID" };
  }

  const secret = context.keyring.decrypt("totp", row.pendingEncryptedSecret);
  const counter = matchingTotpCounter(secret, input.code, context.now);
  if (counter === undefined) {
    return recordFailedCode(tx, row, context, { action: "mfa.enrollment.verified", reason: "invalid_code" });
  }
  const replaced = row.verifiedAt !== null;
  await tx
    .update(mfaEnrollments)
    .set({
      encryptedSecret: row.pendingEncryptedSecret,
      verifiedAt: context.now,
      lastUsedCounter: counter,
      pendingEncryptedSecret: null,
      pendingExpiresAt: null,
      failedAttempts: 0,
      lockedUntil: null,
      updatedAt: context.now,
    })
    .where(eq(mfaEnrollments.userId, input.userId));
  const cleared = await tx
    .update(session)
    .set({ mfaVerifiedUntil: null })
    .where(and(eq(session.userId, input.userId), ne(session.id, input.sessionId)))
    .returning({ id: session.id });
  const elevatedUntil = await elevate(tx, input, context.now);
  const [identity] = await tx.select({ email: user.email }).from(user).where(eq(user.id, input.userId));
  if (identity) {
    await outbox.enqueueEmail({
      template: "email.mfa_changed",
      to: identity.email,
      variables: { changedAt: context.now.toISOString() },
    });
  }
  await recordAudit(tx, {
    action: "mfa.enrollment.verified",
    outcome: "success",
    actor: userActor(input.userId),
    requestId: context.requestId,
    resourceType: "user",
    resourceId: input.userId,
    metadata: { replaced, clearedElevations: cleared.length },
  });
  return { ok: true, elevatedUntil };
}

/**
 * `DELETE /users/:userId/mfa` and `bun run db:reset-mfa` (SEC-03): removes the enrollment (verified,
 * pending, counters, lock) and every elevation of the target, notifies the target and audits.
 * Idempotent: a user without enrollment gets the audit event but no email. Unknown user: 404.
 */
export async function resetMfa(
  tx: Transaction,
  outbox: Outbox,
  input: { targetUserId: string; actor: AuditActor; via: "api" | "cli" },
  context: Omit<MfaContext, "keyring">
): Promise<{ removed: boolean }> {
  const [target] = await tx
    .select({ id: user.id, email: user.email, status: user.status })
    .from(user)
    .where(eq(user.id, input.targetUserId))
    .for("update");
  if (!target) throw new DomainError("NOT_FOUND");
  const removed = await tx
    .delete(mfaEnrollments)
    .where(eq(mfaEnrollments.userId, target.id))
    .returning({ userId: mfaEnrollments.userId });
  await tx.update(session).set({ mfaVerifiedUntil: null }).where(eq(session.userId, target.id));
  const existed = removed.length > 0;
  if (existed && target.status !== "deleted") {
    await outbox.enqueueEmail({
      template: "email.mfa_reset",
      to: target.email,
      variables: { resetAt: context.now.toISOString() },
    });
  }
  await recordAudit(tx, {
    action: "mfa.reset",
    outcome: "success",
    actor: input.actor,
    requestId: context.requestId,
    resourceType: "user",
    resourceId: target.id,
    metadata: { targetUserId: target.id, removed: existed, via: input.via },
  });
  return { removed: existed };
}

export type { MfaState };

export interface MfaSummary {
  state: MfaState;
  verifiedAt: Date | null;
  lockedUntil: Date | null;
}

/** State shown by `/me` and `/mfa/status`; an expired pending enrollment counts as none. */
export async function getMfaSummary(executor: Executor, userId: string, now: Date): Promise<MfaSummary> {
  const [row] = await executor.select().from(mfaEnrollments).where(eq(mfaEnrollments.userId, userId));
  return summarize(row, now);
}

export function summarize(row: EnrollmentRow | undefined, now: Date): MfaSummary {
  const pending = Boolean(row?.pendingEncryptedSecret && row.pendingExpiresAt && row.pendingExpiresAt > now);
  return {
    state: row?.verifiedAt ? "verified" : pending ? "pending" : "not_enrolled",
    verifiedAt: row?.verifiedAt ?? null,
    lockedUntil: activeLock(row, now) ?? null,
  };
}
