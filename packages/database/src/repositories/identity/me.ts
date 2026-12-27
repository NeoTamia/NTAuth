// `GET` and `PATCH /me`: the identity the web app builds its menus from (spec 5.1). Only facts
// about the current user: its own memberships and services, never another user's data.
import type { MembershipStatus, OrganizationRole } from "@neotamia/ntauth-contracts";
import { and, asc, eq, ne } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { user } from "../../schema/auth";
import { services } from "../../schema/iam";
import { organizationMembers, organizations, platformRoleAssignments } from "../../schema/organizations";
import { getMfaSummary, type MfaState } from "./mfa";
import type { IdentityContext } from "./passwords";

export interface MeView {
  id: string;
  email: string;
  name: string;
  platformRoles: "platform_admin"[];
  memberships: {
    organizationId: string;
    organizationName: string;
    organizationSlug: string;
    role: OrganizationRole;
    status: MembershipStatus;
  }[];
  mfa: { state: MfaState; enrolledAt: Date | null; elevatedUntil: Date | null; lockedUntil: Date | null };
  serviceOwnerOf: string[];
}

/** `elevatedUntil` comes from the session the guard resolved (`session.mfa_verified_until`). */
export async function getMe(
  executor: Executor,
  input: { userId: string; elevatedUntil: Date | null },
  now: Date
): Promise<MeView> {
  const [identity] = await executor
    .select({ id: user.id, email: user.email, name: user.name })
    .from(user)
    .where(eq(user.id, input.userId));
  if (!identity) throw new DomainError("AUTHENTICATION_REQUIRED");
  const [roles, memberships, owned, mfa] = await Promise.all([
    executor
      .select({ role: platformRoleAssignments.role })
      .from(platformRoleAssignments)
      .where(eq(platformRoleAssignments.userId, input.userId)),
    executor
      .select({
        organizationId: organizations.id,
        organizationName: organizations.name,
        organizationSlug: organizations.slug,
        role: organizationMembers.role,
        status: organizationMembers.status,
      })
      .from(organizationMembers)
      .innerJoin(organizations, eq(organizations.id, organizationMembers.organizationId))
      .where(and(eq(organizationMembers.userId, input.userId), ne(organizationMembers.status, "removed")))
      .orderBy(asc(organizations.name), asc(organizations.id))
      .limit(500),
    executor
      .select({ key: services.key })
      .from(services)
      .where(eq(services.ownerUserId, input.userId))
      .orderBy(asc(services.key))
      .limit(500),
    getMfaSummary(executor, input.userId, now),
  ]);
  const elevatedUntil = input.elevatedUntil && input.elevatedUntil > now ? input.elevatedUntil : null;
  return {
    ...identity,
    platformRoles: roles.map(row => row.role),
    memberships,
    mfa: { state: mfa.state, enrolledAt: mfa.verifiedAt, elevatedUntil, lockedUntil: mfa.lockedUntil },
    serviceOwnerOf: owned.map(row => row.key),
  };
}

/** `PATCH /me`: only the display name; the email is read-only (spec 1.2). */
export async function updateMyName(
  tx: Transaction,
  input: { userId: string; name: string },
  context: IdentityContext
): Promise<void> {
  const name = input.name.trim();
  const updated = await tx
    .update(user)
    .set({ name, updatedAt: context.now })
    .where(eq(user.id, input.userId))
    .returning({ id: user.id });
  if (updated.length === 0) throw new DomainError("AUTHENTICATION_REQUIRED");
  await recordAudit(tx, {
    action: "me.updated",
    outcome: "success",
    actor: { type: "user", userId: input.userId },
    requestId: context.requestId,
    resourceType: "user",
    resourceId: input.userId,
    metadata: { fields: "name" },
  });
}
