// Owned by lot L2. The two signatures below are frozen by the socle (spec 6.3, 6.5): lot L4
// consumes them. L2 replaces the bodies, never the signatures.
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import type { Executor } from "../../client";
import { NotImplementedError } from "../../errors";

export interface ActiveMembership {
  organizationId: string;
  organizationName: string;
  organizationSlug: string;
  userId: string;
  role: OrganizationRole;
}

/** Active membership of an active user in an active organization, or null. */
export async function getActiveMembership(
  _db: Executor,
  _userId: string,
  _organizationId: string
): Promise<ActiveMembership | null> {
  throw new NotImplementedError("getActiveMembership (lot L2)");
}

export interface EligibleOrganization {
  id: string;
  name: string;
  slug: string;
  role: OrganizationRole;
}

/**
 * Organizations where the user may obtain a token for `service`: active membership, active
 * organization and an active service grant (P7 step 4). Sorted by name, then ID.
 */
export async function listEligibleOrganizations(
  _db: Executor,
  _userId: string,
  _service: string
): Promise<EligibleOrganization[]> {
  throw new NotImplementedError("listEligibleOrganizations (lot L2)");
}
