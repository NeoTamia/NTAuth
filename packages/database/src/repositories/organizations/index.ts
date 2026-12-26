// Owned by lot L2. `getActiveMembership` and `listEligibleOrganizations` are frozen by the socle
// (spec 6.3, 6.5): lot L4 consumes them at authorization, token and refresh time.
import { sql } from "drizzle-orm";
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import type { Executor } from "../../client";
import { isUuid } from "./shared";

export interface ActiveMembership {
  organizationId: string;
  organizationName: string;
  organizationSlug: string;
  userId: string;
  role: OrganizationRole;
}

/**
 * Active membership of an active user in an active organization, or null. Any other state
 * (suspended or removed membership, suspended organization, inactive account, malformed ID) is
 * null: callers deny on null and never need to tell the cases apart.
 */
export async function getActiveMembership(
  db: Executor,
  userId: string,
  organizationId: string
): Promise<ActiveMembership | null> {
  if (!isUuid(organizationId)) return null;
  const rows = await db.execute<{
    organization_id: string;
    name: string;
    slug: string;
    user_id: string;
    role: OrganizationRole;
  }>(sql`
    select o.id as organization_id, o.name, o.slug, m.user_id, m.role
    from organization_members m
    join organizations o on o.id = m.organization_id
    join "user" u on u.id = m.user_id
    where m.user_id = ${userId} and m.organization_id = ${organizationId}
      and m.status = 'active' and o.status = 'active' and u.status = 'active'
  `);
  const row = rows[0];
  if (!row) return null;
  return {
    organizationId: row.organization_id,
    organizationName: row.name,
    organizationSlug: row.slug,
    userId: row.user_id,
    role: row.role,
  };
}

export interface EligibleOrganization {
  id: string;
  name: string;
  slug: string;
  role: OrganizationRole;
}

/**
 * Organizations where the user may obtain a token for `service`: active membership, active
 * organization and an active service grant (P7 step 4). Sorted by name, then ID. The service
 * itself must be active too, and so must the account: an inactive service or user gets no token.
 */
export async function listEligibleOrganizations(
  db: Executor,
  userId: string,
  service: string
): Promise<EligibleOrganization[]> {
  const rows = await db.execute<{ id: string; name: string; slug: string; role: OrganizationRole }>(sql`
    select o.id, o.name, o.slug, m.role
    from organization_members m
    join organizations o on o.id = m.organization_id
    join "user" u on u.id = m.user_id
    join service_grants g on g.organization_id = m.organization_id and g.user_id = m.user_id
    join services s on s.key = g.service
    where m.user_id = ${userId} and g.service = ${service}
      and m.status = 'active' and o.status = 'active' and u.status = 'active'
      and g.status = 'active' and s.status = 'active'
    order by o.name, o.id
  `);
  return rows.map(row => ({ id: row.id, name: row.name, slug: row.slug, role: row.role }));
}

export * from "./access";
export * from "./invitations";
export * from "./members";
export * from "./organizations";
export {
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  revokeOrganizationTokens,
  type Page,
  type PageInput,
  type RequestActor,
} from "./shared";
// The package exports repositories by directory (`repositories/<domain>`), so the audit reads of
// `repositories/audit-read.ts` are published from here.
export * from "../audit-read";
