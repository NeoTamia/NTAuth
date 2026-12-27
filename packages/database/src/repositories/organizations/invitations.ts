// Invitations (P3, SEC-25): 32 random bytes in base64url, only the SHA-256 is stored, 72 h, single
// use, one uniform INVITATION_INVALID for every unusable token. The link travels in an encrypted
// outbox job written in the same transaction (SEC-11) and carries the token in its fragment.
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import { createHash } from "node:crypto";
import { and, desc, eq, sql, type SQL } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Database, Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import type { Keyring } from "../../keyring";
import { transactWithEmail } from "../../outbox";
import { account, user } from "../../schema/auth";
import { invitations, organizationMembers, type InvitationStatus } from "../../schema/organizations";
import { withTransaction } from "../../transaction";
import { assertMayManageRole, authorityOf, lockOrganization, type OrganizationActor } from "./access";
import {
  auditDenials,
  decodeCursor,
  isUuid,
  normalizeEmail,
  pageLimit,
  timestampKey,
  toPage,
  type Page,
  type PageInput,
} from "./shared";

export const INVITATION_TTL_MS = 72 * 60 * 60 * 1000;

export function generateInvitationToken(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
}

export function hashInvitationToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** Better Auth's ID shape: 32 alphanumeric characters. */
export function generateOpaqueId(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  // 256 % 62 = 8: the bias over 62 symbols is negligible for an identifier, not used as a secret.
  return Array.from(bytes, byte => alphabet[byte % alphabet.length]).join("");
}

/** `alice@acme.test` becomes `a***@acme.test`: enough to recognise, not to harvest. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf("@");
  if (at < 1) return "***";
  return `${email.slice(0, 1)}***${email.slice(at)}`;
}

export interface InvitationRecord {
  id: string;
  organizationId: string;
  email: string;
  role: OrganizationRole;
  status: InvitationStatus;
  expired: boolean;
  invitedBy: { userId: string; name: string };
  expiresAt: Date;
  createdAt: Date;
}

function invitationColumns(now: Date) {
  return {
    id: invitations.id,
    organizationId: invitations.organizationId,
    email: invitations.email,
    role: invitations.role,
    status: invitations.status,
    expired: sql<boolean>`(${invitations.status} = 'pending' and ${invitations.expiresAt} <= ${now})`,
    inviterId: invitations.invitedByUserId,
    inviterName: user.name,
    expiresAt: invitations.expiresAt,
    createdAt: invitations.createdAt,
    cursorKey: timestampKey(invitations.createdAt),
  };
}

type InvitationRow = {
  id: string;
  organizationId: string;
  email: string;
  role: OrganizationRole;
  status: InvitationStatus;
  expired: boolean;
  inviterId: string;
  inviterName: string;
  expiresAt: Date;
  createdAt: Date;
  cursorKey: string;
};

function toInvitation(row: InvitationRow): InvitationRecord {
  return {
    id: row.id,
    organizationId: row.organizationId,
    email: row.email,
    role: row.role,
    status: row.status,
    expired: row.expired,
    invitedBy: { userId: row.inviterId, name: row.inviterName },
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
  };
}

export async function listInvitations(
  db: Executor,
  organizationId: string,
  input: PageInput & { status?: InvitationStatus | undefined; now: Date }
): Promise<Page<InvitationRecord>> {
  const limit = pageLimit(input);
  const cursor = decodeCursor(input.cursor, 2);
  const filters: (SQL | undefined)[] = [
    eq(invitations.organizationId, organizationId),
    input.status ? eq(invitations.status, input.status) : undefined,
    cursor
      ? sql`(${invitations.createdAt}, ${invitations.id}) < (${cursor[0]}::timestamptz, ${cursor[1]}::uuid)`
      : undefined,
  ];
  const rows = await db
    .select(invitationColumns(input.now))
    .from(invitations)
    .innerJoin(user, eq(user.id, invitations.invitedByUserId))
    .where(and(...filters))
    .orderBy(desc(invitations.createdAt), desc(invitations.id))
    .limit(limit + 1);
  const page = toPage(rows, limit, row => [row.cursorKey, row.id]);
  return { items: page.items.map(toInvitation), nextCursor: page.nextCursor };
}

async function requireInvitation(db: Executor, invitationId: string, now: Date): Promise<InvitationRecord> {
  const [row] = await db
    .select(invitationColumns(now))
    .from(invitations)
    .innerJoin(user, eq(user.id, invitations.invitedByUserId))
    .where(eq(invitations.id, invitationId));
  if (!row) throw new DomainError("NOT_FOUND");
  return toInvitation(row);
}

/** Organization of an invitation, for the route guard; null when the ID matches nothing. */
export async function findInvitationOrganization(db: Executor, invitationId: string): Promise<string | null> {
  if (!isUuid(invitationId)) return null;
  const [row] = await db
    .select({ organizationId: invitations.organizationId })
    .from(invitations)
    .where(eq(invitations.id, invitationId));
  return row?.organizationId ?? null;
}

export interface CreateInvitationInput {
  actor: OrganizationActor & { name: string };
  organizationId: string;
  email: string;
  role: OrganizationRole;
  now: Date;
  /** Public origin of the web app (SEC-01), for the acceptance link. */
  publicOrigin: string;
}

/**
 * Creates an invitation and its email in one transaction. A pending invitation for the same email
 * is cancelled and replaced ("Relancer" recreates). Only an owner invites an owner or replaces an
 * owner invitation. The token is returned once, for tests and logs never see it otherwise.
 */
export async function createInvitation(
  db: Database,
  keyring: Keyring,
  input: CreateInvitationInput
): Promise<{ invitation: InvitationRecord; token: string }> {
  const email = normalizeEmail(input.email);
  return auditDenials(
    db,
    {
      action: "invitation.created",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "invitation",
      organizationId: input.organizationId,
      metadata: { role: input.role },
    },
    () =>
      transactWithEmail(db, keyring, async (tx, outbox) => {
        const organization = await lockOrganization(tx, input.organizationId);
        const authority = await authorityOf(tx, organization, input.actor);
        assertMayManageRole(authority, input.role);
        if (organization.status !== "active") {
          throw new DomainError("FORBIDDEN", { detail: "The organization is suspended" });
        }

        const existingMember = await tx.execute<{ status: string }>(sql`
          select m.status from organization_members m join "user" u on u.id = m.user_id
          where m.organization_id = ${organization.id} and u.email = ${email} and m.status <> 'removed'
        `);
        if (existingMember.length > 0) {
          throw new DomainError("VALIDATION_ERROR", {
            detail: "This person is already a member of the organization",
            issues: [{ path: "body:/email", code: "already_member", message: "Already a member" }],
          });
        }

        const [previous] = await tx
          .select({ id: invitations.id, role: invitations.role })
          .from(invitations)
          .where(
            and(
              eq(invitations.organizationId, organization.id),
              eq(invitations.email, email),
              eq(invitations.status, "pending")
            )
          )
          .for("update");
        if (previous) {
          assertMayManageRole(authority, previous.role);
          await tx
            .update(invitations)
            .set({ status: "cancelled", cancelledAt: input.now })
            .where(eq(invitations.id, previous.id));
        }

        const token = generateInvitationToken();
        const expiresAt = new Date(input.now.getTime() + INVITATION_TTL_MS);
        const [row] = await tx
          .insert(invitations)
          .values({
            organizationId: organization.id,
            email,
            role: input.role,
            tokenHash: hashInvitationToken(token),
            invitedByUserId: input.actor.userId,
            expiresAt,
          })
          .returning({ id: invitations.id });
        if (!row) throw new Error("Invitation insert returned no row");

        const acceptUrl = new URL("/invitations/accept", input.publicOrigin);
        acceptUrl.hash = `token=${token}`;
        await outbox.enqueueEmail({
          template: "email.invitation",
          to: email,
          variables: {
            organizationName: organization.name,
            role: input.role,
            inviterName: input.actor.name,
            acceptUrl: acceptUrl.toString(),
            expiresAt: expiresAt.toISOString(),
          },
          deduplicationKey: `invitation:${row.id}`,
        });
        await recordAudit(tx, {
          action: "invitation.created",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "invitation",
          resourceId: row.id,
          organizationId: organization.id,
          metadata: { role: input.role, invitationId: row.id, replacedInvitationId: previous?.id ?? null },
        });
        return { invitation: await requireInvitation(tx, row.id, input.now), token };
      })
  );
}

/**
 * Cancels a pending invitation. Cancelling an already cancelled one changes nothing; an accepted
 * invitation cannot be cancelled (INVITATION_INVALID).
 */
export async function cancelInvitation(
  db: Database,
  input: { actor: OrganizationActor; invitationId: string; now: Date }
): Promise<{ cancelled: boolean }> {
  const organizationId = await findInvitationOrganization(db, input.invitationId);
  if (!organizationId) throw new DomainError("NOT_FOUND");
  return auditDenials(
    db,
    {
      action: "invitation.cancelled",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "invitation",
      resourceId: input.invitationId,
      organizationId,
      metadata: { invitationId: input.invitationId },
    },
    () =>
      withTransaction(db, async tx => {
        const organization = await lockOrganization(tx, organizationId);
        const authority = await authorityOf(tx, organization, input.actor);
        const [invitation] = await tx
          .select({ status: invitations.status, role: invitations.role })
          .from(invitations)
          .where(eq(invitations.id, input.invitationId))
          .for("update");
        if (!invitation) throw new DomainError("NOT_FOUND");
        assertMayManageRole(authority, invitation.role);
        if (invitation.status === "cancelled") return { cancelled: false };
        if (invitation.status === "accepted") throw new DomainError("INVITATION_INVALID");
        await tx
          .update(invitations)
          .set({ status: "cancelled", cancelledAt: input.now })
          .where(eq(invitations.id, input.invitationId));
        await recordAudit(tx, {
          action: "invitation.cancelled",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "invitation",
          resourceId: input.invitationId,
          organizationId,
          metadata: { invitationId: input.invitationId, role: invitation.role },
        });
        return { cancelled: true };
      })
  );
}

interface UsableInvitation {
  id: string;
  organizationId: string;
  organizationName: string;
  email: string;
  role: OrganizationRole;
  expiresAt: Date;
}

/** Pending, unexpired invitation of an active organization, or INVITATION_INVALID. */
async function usableInvitation(
  executor: Executor,
  token: string,
  now: Date,
  lock: boolean
): Promise<UsableInvitation> {
  const rows = await executor.execute<{
    id: string;
    organization_id: string;
    organization_name: string;
    email: string;
    role: OrganizationRole;
    status: InvitationStatus;
    expires_at: Date | string;
    organization_status: string;
  }>(sql`
    select i.id, i.organization_id, o.name as organization_name, i.email, i.role, i.status, i.expires_at,
      o.status as organization_status
    from invitations i join organizations o on o.id = i.organization_id
    where i.token_hash = ${hashInvitationToken(token)}
    ${lock ? sql`for update of i` : sql``}
  `);
  const row = rows[0];
  const expiresAt = row ? new Date(row.expires_at) : undefined;
  if (
    !row ||
    !expiresAt ||
    row.status !== "pending" ||
    expiresAt.getTime() <= now.getTime() ||
    row.organization_status !== "active"
  ) {
    throw new DomainError("INVITATION_INVALID");
  }
  return {
    id: row.id,
    organizationId: row.organization_id,
    organizationName: row.organization_name,
    email: row.email,
    role: row.role,
    expiresAt,
  };
}

async function accountExists(executor: Executor, email: string): Promise<boolean> {
  const [row] = await executor.select({ id: user.id }).from(user).where(eq(user.email, email));
  return row !== undefined;
}

export async function previewInvitation(
  db: Executor,
  token: string,
  now: Date
): Promise<{
  organizationName: string;
  role: OrganizationRole;
  maskedEmail: string;
  accountExists: boolean;
  expiresAt: Date;
}> {
  const invitation = await usableInvitation(db, token, now, false);
  return {
    organizationName: invitation.organizationName,
    role: invitation.role,
    maskedEmail: maskEmail(invitation.email),
    accountExists: await accountExists(db, invitation.email),
    expiresAt: invitation.expiresAt,
  };
}

/** Whether a new account must be created for this invitation (the route hashes a password only then). */
export async function invitationNeedsAccount(db: Executor, token: string, now: Date): Promise<boolean> {
  const invitation = await usableInvitation(db, token, now, false);
  return !(await accountExists(db, invitation.email));
}

export interface AcceptInvitationInput {
  token: string;
  /** Required with `passwordHash` when no account exists for the invited email; forbidden otherwise. */
  name?: string | undefined;
  /** Hash produced by Better Auth's password hasher. */
  passwordHash?: string | undefined;
  now: Date;
  requestId: string;
}

function credentialIssue(path: string, code: string, message: string): DomainError {
  return new DomainError("VALIDATION_ERROR", { issues: [{ path: `body:/${path}`, code, message }] });
}

async function insertInvitedUser(
  tx: Transaction,
  invitation: UsableInvitation,
  input: AcceptInvitationInput
): Promise<string> {
  if (input.name === undefined) throw credentialIssue("name", "required", "Name is required");
  if (input.passwordHash === undefined) throw credentialIssue("password", "required", "Password is required");
  const userId = generateOpaqueId();
  const inserted = await tx
    .insert(user)
    .values({
      id: userId,
      email: invitation.email,
      name: input.name.trim(),
      emailVerified: true,
      status: "active",
    })
    .onConflictDoNothing({ target: user.email })
    .returning({ id: user.id });
  // Another invitation created the account in parallel: the client restarts from the preview.
  if (inserted.length === 0) throw new DomainError("INVITATION_INVALID");
  await tx.insert(account).values({
    id: generateOpaqueId(),
    accountId: userId,
    providerId: "credential",
    userId,
    password: input.passwordHash,
  });
  return userId;
}

/**
 * Accepts an invitation atomically: account (user and credential, verified email) when needed,
 * membership and invitation state, audit. The invitation row is locked first, so two parallel
 * acceptances of one token create one account; the second sees INVITATION_INVALID.
 */
export async function acceptInvitation(
  db: Database,
  input: AcceptInvitationInput
): Promise<{ organizationId: string; userId: string; accountCreated: boolean }> {
  return withTransaction(db, async tx => {
    const invitation = await usableInvitation(tx, input.token, input.now, true);
    const [existing] = await tx
      .select({ id: user.id })
      .from(user)
      .where(eq(user.email, invitation.email))
      .for("update");
    if (existing && (input.name !== undefined || input.passwordHash !== undefined)) {
      throw credentialIssue(
        input.passwordHash === undefined ? "name" : "password",
        "account_exists",
        "The account already exists"
      );
    }
    const userId = existing?.id ?? (await insertInvitedUser(tx, invitation, input));

    const [membership] = await tx
      .select({ status: organizationMembers.status })
      .from(organizationMembers)
      .where(
        and(eq(organizationMembers.organizationId, invitation.organizationId), eq(organizationMembers.userId, userId))
      )
      .for("update");
    if (membership && membership.status !== "removed") throw new DomainError("INVITATION_INVALID");
    if (membership) {
      await tx
        .update(organizationMembers)
        .set({ role: invitation.role, status: "active" })
        .where(
          and(eq(organizationMembers.organizationId, invitation.organizationId), eq(organizationMembers.userId, userId))
        );
    } else {
      await tx
        .insert(organizationMembers)
        .values({ organizationId: invitation.organizationId, userId, role: invitation.role, status: "active" });
    }
    await tx
      .update(invitations)
      .set({ status: "accepted", acceptedAt: input.now, acceptedUserId: userId })
      .where(eq(invitations.id, invitation.id));
    await recordAudit(tx, {
      action: "invitation.accepted",
      outcome: "success",
      actor: { type: "user", userId },
      requestId: input.requestId,
      resourceType: "invitation",
      resourceId: invitation.id,
      organizationId: invitation.organizationId,
      metadata: { invitationId: invitation.id, role: invitation.role, accountCreated: existing === undefined },
    });
    return { organizationId: invitation.organizationId, userId, accountCreated: existing === undefined };
  });
}
