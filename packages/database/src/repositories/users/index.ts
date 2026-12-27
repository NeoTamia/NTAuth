// Owned by lot L2 (spec 6.3): platform user administration, lifecycle (P8, SEC-24) and platform
// roles. `revokeUserAuthState` keeps the signature reserved by the socle.
import type { MfaState, UserStatus } from "@neotamia/ntauth-contracts";
import { and, desc, eq, ilike, or, sql, type SQL } from "drizzle-orm";
import { recordAudit } from "../../audit";
import { bumpAuthGeneration } from "../../auth-generation";
import type { Database, Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import type { IamInvalidationScope } from "../iam";
import { revokeMemberIamState as revokeMemberIamStateOfL3 } from "../iam";
import { memberColumns, type MemberIamRevoker, type MemberRecord } from "../organizations/members";
import {
  auditDenials,
  containsPattern,
  decodeCursor,
  pageLimit,
  timestampKey,
  toPage,
  type Page,
  type PageInput,
  type RequestActor,
} from "../organizations/shared";
import { account, session, user } from "../../schema/auth";
import {
  mfaEnrollments,
  organizationMembers,
  organizations,
  passwordResetRequests,
  platformRoleAssignments,
} from "../../schema/organizations";
import { withTransaction } from "../../transaction";

/**
 * Revokes every session and refresh-token family of the user and records still-valid access
 * token `jti`s, in the caller's transaction (SEC-24).
 *
 * Sessions are deleted (Better Auth has no revoked state), refresh tokens and stored access tokens
 * are marked revoked. JWT access tokens are not stored, so their `jti`s are unknown here: they stop
 * working because their `sid` no longer names an active session (SEC-14 checks it per request).
 */
export async function revokeUserAuthState(
  tx: Transaction,
  userId: string
): Promise<{ revokedSessions: number; revokedRefreshFamilies: number }> {
  // First: a rotation in flight then drops the token it mints (V2-04).
  await bumpAuthGeneration(tx, userId);
  const refresh = await tx.execute<{ id: string }>(sql`
    update oauth_refresh_token set revoked = now() where user_id = ${userId} and revoked is null returning id
  `);
  await tx.execute(sql`update oauth_access_token set revoked = now() where user_id = ${userId} and revoked is null`);
  const sessions = await tx.delete(session).where(eq(session.userId, userId)).returning({ id: session.id });
  return { revokedSessions: sessions.length, revokedRefreshFamilies: refresh.length };
}

export interface UserSummaryRecord {
  id: string;
  email: string;
  name: string;
  status: UserStatus;
  platformRoles: "platform_admin"[];
  mfaState: MfaState;
  organizationCount: number;
  createdAt: Date;
}

export interface UserDetailRecord extends UserSummaryRecord {
  memberships: MemberRecord[];
  activeSessionCount: number;
  statusChangedAt: Date | null;
}

// Correlated subqueries name the outer table explicitly (see organizations.ts).
const isPlatformAdmin = sql<boolean>`exists (
  select 1 from platform_role_assignments p where p.user_id = "user"."id" and p.role = 'platform_admin'
)`;

function summaryColumns(now: Date) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    status: user.status,
    platformAdmin: isPlatformAdmin,
    mfaState: sql<MfaState>`coalesce((
      select case
        when m.verified_at is not null then 'verified'
        when m.pending_expires_at > ${now} then 'pending'
        else 'not_enrolled' end
      from mfa_enrollments m where m.user_id = "user"."id"
    ), 'not_enrolled')`,
    organizationCount: sql<number>`(
      select count(*)::int from organization_members m where m.user_id = "user"."id" and m.status <> 'removed'
    )`.mapWith(Number),
    createdAt: user.createdAt,
    cursorKey: timestampKey(user.createdAt),
  };
}

type SummaryRow = {
  id: string;
  email: string;
  name: string;
  status: UserStatus;
  platformAdmin: boolean;
  mfaState: MfaState;
  organizationCount: number;
  createdAt: Date;
};

function toSummary(row: SummaryRow): UserSummaryRecord {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    status: row.status,
    platformRoles: row.platformAdmin ? ["platform_admin"] : [],
    mfaState: row.mfaState,
    organizationCount: row.organizationCount,
    createdAt: row.createdAt,
  };
}

export interface UserListInput extends PageInput {
  query?: string | undefined;
  status?: UserStatus | undefined;
  platformRole?: "platform_admin" | undefined;
  now: Date;
}

export async function listUsers(db: Executor, input: UserListInput): Promise<Page<UserSummaryRecord>> {
  const limit = pageLimit(input);
  const cursor = decodeCursor(input.cursor, 2);
  const filters: (SQL | undefined)[] = [
    input.status ? eq(user.status, input.status) : undefined,
    input.platformRole ? isPlatformAdmin : undefined,
    input.query
      ? or(ilike(user.name, containsPattern(input.query)), ilike(user.email, containsPattern(input.query)))
      : undefined,
    cursor ? sql`(${user.createdAt}, ${user.id}) < (${cursor[0]}::timestamptz, ${cursor[1]})` : undefined,
  ];
  const rows = await db
    .select(summaryColumns(input.now))
    .from(user)
    .where(and(...filters))
    .orderBy(desc(user.createdAt), desc(user.id))
    .limit(limit + 1);
  const page = toPage(rows, limit, row => [row.cursorKey, row.id]);
  return { items: page.items.map(toSummary), nextCursor: page.nextCursor };
}

export async function getUserDetail(db: Executor, userId: string, now: Date): Promise<UserDetailRecord | null> {
  const [row] = await db
    .select({ ...summaryColumns(now), statusChangedAt: user.statusChangedAt })
    .from(user)
    .where(eq(user.id, userId));
  if (!row) return null;
  const memberships = await db
    .select(memberColumns)
    .from(organizationMembers)
    .innerJoin(user, eq(user.id, organizationMembers.userId))
    .innerJoin(organizations, eq(organizations.id, organizationMembers.organizationId))
    .where(eq(organizationMembers.userId, userId))
    .orderBy(organizations.name, organizations.id)
    .limit(500);
  const [sessions] = await db
    .select({ count: sql<number>`count(*)::int`.mapWith(Number) })
    .from(session)
    .where(and(eq(session.userId, userId), sql`${session.expiresAt} > ${now}`));
  return {
    ...toSummary(row),
    memberships,
    activeSessionCount: sessions?.count ?? 0,
    statusChangedAt: row.statusChangedAt,
  };
}

async function requireUserDetail(db: Executor, userId: string, now: Date): Promise<UserDetailRecord> {
  const detail = await getUserDetail(db, userId, now);
  if (!detail) throw new DomainError("NOT_FOUND");
  return detail;
}

async function lockUser(tx: Transaction, userId: string): Promise<{ status: UserStatus }> {
  const [row] = await tx.select({ status: user.status }).from(user).where(eq(user.id, userId)).for("update");
  if (!row) throw new DomainError("NOT_FOUND");
  return row;
}

/**
 * Locks every platform administrator assignment, then checks that one with an active account
 * remains besides `targetUserId`: concurrent demotions or suspensions serialize on these rows.
 * The statuses are read by a second statement (V2-15): under READ COMMITTED a statement keeps the
 * snapshot it started with, so reading them in the locking statement would miss the suspension
 * committed by the transaction it waited for, and two administrators suspending each other would
 * both pass.
 */
async function assertAnotherActivePlatformAdmin(tx: Transaction, targetUserId: string): Promise<void> {
  const holders = await tx.execute<{ user_id: string }>(sql`
    select user_id from platform_role_assignments where role = 'platform_admin' order by user_id for update
  `);
  const others = holders.map(row => row.user_id).filter(userId => userId !== targetUserId);
  if (others.length === 0) throw new DomainError("LAST_PLATFORM_ADMIN_REQUIRED");
  const rows = await tx.execute<{ status: UserStatus }>(sql`
    select status from "user" where id in (${sql.join(
      others.map(userId => sql`${userId}`),
      sql`, `
    )})
  `);
  if (!rows.some(row => row.status === "active")) {
    throw new DomainError("LAST_PLATFORM_ADMIN_REQUIRED");
  }
}

async function holdsPlatformAdmin(tx: Transaction, userId: string): Promise<boolean> {
  const [row] = await tx
    .select({ userId: platformRoleAssignments.userId })
    .from(platformRoleAssignments)
    .where(and(eq(platformRoleAssignments.userId, userId), eq(platformRoleAssignments.role, "platform_admin")));
  return row !== undefined;
}

function assertNotSelf(actor: RequestActor, targetUserId: string): void {
  if (actor.userId === targetUserId) throw new DomainError("SELF_MODIFICATION_FORBIDDEN");
}

async function activeOrganizationsOf(executor: Executor, userId: string): Promise<IamInvalidationScope[]> {
  const rows = await executor
    .select({ organizationId: organizationMembers.organizationId })
    .from(organizationMembers)
    .where(and(eq(organizationMembers.userId, userId), sql`${organizationMembers.status} <> 'removed'`));
  return rows.map(row => ({ kind: "member", organizationId: row.organizationId, userId }));
}

export type ReversibleUserStatus = "active" | "suspended" | "deactivated";

/**
 * Reversible lifecycle (P8): suspending or deactivating revokes sessions and refresh families in the
 * same transaction (SEC-24); reactivating allows a new sign-in but revives no old token.
 */
export async function setUserStatus(
  db: Database,
  input: { actor: RequestActor; userId: string; status: ReversibleUserStatus; now: Date }
): Promise<{ user: UserDetailRecord; invalidations: IamInvalidationScope[] }> {
  return auditDenials(
    db,
    {
      action: "user.status_changed",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { targetUserId: input.userId, to: input.status },
    },
    () =>
      withTransaction(db, async tx => {
        const current = await lockUser(tx, input.userId);
        assertNotSelf(input.actor, input.userId);
        if (current.status === "deleted" || current.status === input.status) {
          throw new DomainError("USER_TRANSITION_INVALID");
        }
        if (input.status !== "active" && (await holdsPlatformAdmin(tx, input.userId))) {
          await assertAnotherActivePlatformAdmin(tx, input.userId);
        }
        await tx
          .update(user)
          .set({ status: input.status, statusChangedAt: input.now })
          .where(eq(user.id, input.userId));
        const revoked =
          input.status === "active"
            ? { revokedSessions: 0, revokedRefreshFamilies: 0 }
            : await revokeUserAuthState(tx, input.userId);
        await recordAudit(tx, {
          action: "user.status_changed",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "user",
          resourceId: input.userId,
          metadata: {
            targetUserId: input.userId,
            from: current.status,
            to: input.status,
            revokedSessions: revoked.revokedSessions,
            revokedRefreshTokens: revoked.revokedRefreshFamilies,
          },
        });
        return {
          user: await requireUserDetail(tx, input.userId, input.now),
          invalidations: await activeOrganizationsOf(tx, input.userId),
        };
      })
  );
}

/**
 * Terminal deletion (P8): the row stays for the audit, anonymized (`deleted+<id>@invalid`, empty
 * name), credentials, MFA, reset requests, sessions and platform roles go, every membership becomes
 * `removed` with its IAM state revoked by lot L3.
 */
export async function deleteUser(
  db: Database,
  input: { actor: RequestActor; userId: string; now: Date },
  options: { revokeMemberIamState?: MemberIamRevoker } = {}
): Promise<{ invalidations: IamInvalidationScope[] }> {
  const revokeIam = options.revokeMemberIamState ?? revokeMemberIamStateOfL3;
  return auditDenials(
    db,
    {
      action: "user.deleted",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { targetUserId: input.userId },
    },
    () =>
      withTransaction(db, async tx => {
        const current = await lockUser(tx, input.userId);
        assertNotSelf(input.actor, input.userId);
        if (current.status === "deleted") throw new DomainError("USER_TRANSITION_INVALID");
        if (await holdsPlatformAdmin(tx, input.userId)) await assertAnotherActivePlatformAdmin(tx, input.userId);

        const invalidations = await activeOrganizationsOf(tx, input.userId);
        const revoked = await revokeUserAuthState(tx, input.userId);
        for (const scope of invalidations) {
          if (scope.kind !== "member") continue;
          // oxlint-disable-next-line eslint/no-await-in-loop -- one transaction: statements run in order anyway.
          await revokeIam(tx, scope.organizationId, input.userId, { actorUserId: input.actor.userId, now: input.now });
        }
        await tx
          .update(organizationMembers)
          .set({ status: "removed" })
          .where(and(eq(organizationMembers.userId, input.userId), sql`${organizationMembers.status} <> 'removed'`));
        await tx.delete(account).where(eq(account.userId, input.userId));
        await tx.delete(mfaEnrollments).where(eq(mfaEnrollments.userId, input.userId));
        await tx.delete(passwordResetRequests).where(eq(passwordResetRequests.userId, input.userId));
        await tx.delete(platformRoleAssignments).where(eq(platformRoleAssignments.userId, input.userId));
        await tx
          .update(user)
          .set({
            email: `deleted+${input.userId.toLowerCase()}@invalid`,
            name: "",
            image: null,
            emailVerified: false,
            status: "deleted",
            statusChangedAt: input.now,
            deletedAt: input.now,
          })
          .where(eq(user.id, input.userId));
        await recordAudit(tx, {
          action: "user.deleted",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "user",
          resourceId: input.userId,
          metadata: {
            targetUserId: input.userId,
            revokedSessions: revoked.revokedSessions,
            removedMemberships: invalidations.length,
          },
        });
        return { invalidations };
      })
  );
}

/** Global revocation by a platform administrator (sessions and refresh families). */
export async function revokeUserSessions(
  db: Database,
  input: { actor: RequestActor; userId: string }
): Promise<{ revokedSessions: number; revokedRefreshFamilies: number }> {
  return withTransaction(db, async tx => {
    await lockUser(tx, input.userId);
    const revoked = await revokeUserAuthState(tx, input.userId);
    await recordAudit(tx, {
      action: "user.sessions_revoked",
      outcome: "success",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: {
        targetUserId: input.userId,
        count: revoked.revokedSessions,
        revokedRefreshTokens: revoked.revokedRefreshFamilies,
      },
    });
    return revoked;
  });
}

/** Grants `platform_admin` to an active account. Granting it again changes nothing. */
export async function grantPlatformRole(
  db: Database,
  input: { actor: RequestActor; userId: string; role: "platform_admin" }
): Promise<{ granted: boolean }> {
  return withTransaction(db, async tx => {
    const target = await lockUser(tx, input.userId);
    if (target.status !== "active") throw new DomainError("USER_TRANSITION_INVALID");
    const inserted = await tx
      .insert(platformRoleAssignments)
      .values({ userId: input.userId, role: input.role, createdByUserId: input.actor.userId })
      .onConflictDoNothing()
      .returning({ userId: platformRoleAssignments.userId });
    if (inserted.length === 0) return { granted: false };
    await recordAudit(tx, {
      action: "platform_role.granted",
      outcome: "success",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { targetUserId: input.userId, role: input.role },
    });
    return { granted: true };
  });
}

/**
 * Revokes `platform_admin`; never one's own (spec 1.3), never the last active one. Revoking a role
 * the user does not hold changes nothing.
 */
export async function revokePlatformRole(
  db: Database,
  input: { actor: RequestActor; userId: string; role: "platform_admin" }
): Promise<{ revoked: boolean }> {
  return auditDenials(
    db,
    {
      action: "platform_role.revoked",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "user",
      resourceId: input.userId,
      metadata: { targetUserId: input.userId, role: input.role },
    },
    () =>
      withTransaction(db, async tx => {
        await lockUser(tx, input.userId);
        assertNotSelf(input.actor, input.userId);
        if (!(await holdsPlatformAdmin(tx, input.userId))) return { revoked: false };
        await assertAnotherActivePlatformAdmin(tx, input.userId);
        await tx
          .delete(platformRoleAssignments)
          .where(and(eq(platformRoleAssignments.userId, input.userId), eq(platformRoleAssignments.role, input.role)));
        // The former administrator keeps their session, without the MFA elevation of the role.
        await tx.update(session).set({ mfaVerifiedUntil: null }).where(eq(session.userId, input.userId));
        await recordAudit(tx, {
          action: "platform_role.revoked",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "user",
          resourceId: input.userId,
          metadata: { targetUserId: input.userId, role: input.role },
        });
        return { revoked: true };
      })
  );
}
