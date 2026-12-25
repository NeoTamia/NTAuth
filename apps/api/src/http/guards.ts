// Authorization guards shared by every lot (spec 1.3, 1.5). They throw `DomainError`, which the
// error hook turns into a problem. Two planes: platform roles (always behind an MFA elevation,
// SEC-26) and organization roles (owner > admin > member). Resources of another organization
// answer 404, never 403 (SEC-29).
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import { DomainError, type Database } from "@neotamia/ntauth-database";
import { sql } from "drizzle-orm";
import type { Auth } from "../auth/better-auth";
import type { Clock } from "./request-context";

export interface SessionActor {
  userId: string;
  sessionId: string;
  email: string;
  name: string;
  platformAdmin: boolean;
  mfaEnrolled: boolean;
  /** End of the MFA elevation of this session (`session.mfa_verified_until`), if any. */
  elevatedUntil: Date | null;
}

export interface OrganizationAccess {
  actor: SessionActor;
  organizationId: string;
  /** Membership role, or null when access comes from an elevated platform administrator. */
  role: OrganizationRole | null;
  via: "membership" | "platform_admin";
}

/** Route access levels of spec 1.5, declared in each route's `detail` for generated tests (SEC-26). */
export type RouteAccess = "Public" | "Session" | "Org:admin" | "Org:owner" | "PA" | "SvcOwner" | "Bearer";
export const routeAccess = (access: RouteAccess) => ({ "x-ntauth-access": access });

const ROLE_RANK: Record<OrganizationRole, number> = { member: 1, admin: 2, owner: 3 };

export interface Guards {
  requireSession(request: Request): Promise<SessionActor>;
  /** Platform administrator; `elevated` (default true) also requires an active MFA elevation. */
  requirePlatformAdmin(request: Request, options?: { elevated?: boolean }): Promise<SessionActor>;
  /** Active membership with at least `minimum`, or an elevated platform administrator. */
  requireOrgRole(request: Request, organizationId: string, minimum: OrganizationRole): Promise<OrganizationAccess>;
  /** Owner of the service, or an elevated platform administrator. Unknown service: 404. */
  requireServiceOwner(
    request: Request,
    serviceKey: string
  ): Promise<{ actor: SessionActor; via: "owner" | "platform_admin" }>;
  isElevated(actor: SessionActor): boolean;
}

export function createGuards(deps: { auth: Auth; db: Database; clock: Clock }): Guards {
  const { auth, db, clock } = deps;

  async function requireSession(request: Request): Promise<SessionActor> {
    const result = await auth.api.getSession({ headers: request.headers }).catch(() => null);
    if (!result) throw new DomainError("AUTHENTICATION_REQUIRED");
    // One query re-reads what a stale cookie could not know: user status, platform role, MFA state.
    const rows = await db.execute<{
      status: string;
      email_verified: boolean;
      email: string;
      name: string;
      mfa_verified_until: Date | string | null;
      platform_admin: boolean;
      mfa_enrolled: boolean;
    }>(sql`
      select u.status, u.email_verified, u.email, u.name, s.mfa_verified_until,
        exists(select 1 from platform_role_assignments p where p.user_id = u.id and p.role = 'platform_admin') as platform_admin,
        exists(select 1 from mfa_enrollments m where m.user_id = u.id and m.verified_at is not null) as mfa_enrolled
      from "session" s join "user" u on u.id = s.user_id
      where s.id = ${result.session.id} and s.expires_at > ${clock.now()}
    `);
    const row = rows[0];
    if (!row || row.status !== "active" || !row.email_verified) throw new DomainError("AUTHENTICATION_REQUIRED");
    return {
      userId: result.user.id,
      sessionId: result.session.id,
      email: row.email,
      name: row.name,
      platformAdmin: row.platform_admin,
      mfaEnrolled: row.mfa_enrolled,
      elevatedUntil: row.mfa_verified_until === null ? null : new Date(row.mfa_verified_until),
    };
  }

  function isElevated(actor: SessionActor): boolean {
    return actor.elevatedUntil !== null && actor.elevatedUntil.getTime() > clock.now().getTime();
  }

  /** P2: 428 without enrollment, then 403 MFA_CHALLENGE_REQUIRED without a live elevation. */
  function assertElevated(actor: SessionActor): void {
    if (!actor.mfaEnrolled) throw new DomainError("MFA_ENROLLMENT_REQUIRED");
    if (!isElevated(actor)) throw new DomainError("MFA_CHALLENGE_REQUIRED");
  }

  async function requirePlatformAdmin(request: Request, options: { elevated?: boolean } = {}): Promise<SessionActor> {
    const actor = await requireSession(request);
    if (!actor.platformAdmin) throw new DomainError("FORBIDDEN");
    if (options.elevated !== false) assertElevated(actor);
    return actor;
  }

  async function requireOrgRole(
    request: Request,
    organizationId: string,
    minimum: OrganizationRole
  ): Promise<OrganizationAccess> {
    const actor = await requireSession(request);
    const rows = await db.execute<{ role: OrganizationRole | null; organization_exists: boolean }>(sql`
      select m.role, true as organization_exists
      from organizations o
      left join organization_members m
        on m.organization_id = o.id and m.user_id = ${actor.userId} and m.status = 'active'
      where o.id = ${organizationId}
    `);
    const row = rows[0];
    if (row?.role && ROLE_RANK[row.role] >= ROLE_RANK[minimum]) {
      return { actor, organizationId, role: row.role, via: "membership" };
    }
    if (actor.platformAdmin) {
      if (!row) throw new DomainError("NOT_FOUND");
      assertElevated(actor);
      return { actor, organizationId, role: row.role, via: "platform_admin" };
    }
    // Members with a lower role learn nothing more than outsiders would about other resources,
    // but they know the organization exists: 403. Outsiders get 404.
    if (row?.role) throw new DomainError("FORBIDDEN");
    throw new DomainError("NOT_FOUND");
  }

  async function requireServiceOwner(request: Request, serviceKey: string) {
    const actor = await requireSession(request);
    const rows = await db.execute<{ owner_user_id: string }>(
      sql`select owner_user_id from services where key = ${serviceKey}`
    );
    const owner = rows[0]?.owner_user_id;
    if (owner === actor.userId) return { actor, via: "owner" as const };
    if (actor.platformAdmin && owner !== undefined) {
      assertElevated(actor);
      return { actor, via: "platform_admin" as const };
    }
    throw new DomainError(owner === undefined ? "NOT_FOUND" : "FORBIDDEN");
  }

  return { requireSession, requirePlatformAdmin, requireOrgRole, requireServiceOwner, isElevated };
}
