// Consents a user gave to OAuth clients (NTAUTH-138): one per (user, client, organization), D9.
// Better Auth writes them at `/oauth2/consent`; NTAuth lists them for their owner and revokes them
// with every token of the same triplet, like the other revocations (V2-04: generation first).
import { and, desc, eq, sql } from "drizzle-orm";
import { bumpAuthGeneration } from "../../auth-generation";
import type { Executor } from "../../client";
import { oauthClient, oauthConsent } from "../../schema/oauth";
import { organizations } from "../../schema/organizations";

/** A user, a client and an organization: what a consent, a refresh family and a token share. */
export interface OAuthGrantKey {
  userId: string;
  clientId: string;
  /** `reference_id` of the consent; null only for a consent stored without organization. */
  organizationId: string | null;
}

export interface OAuthConsentRecord {
  id: string;
  clientId: string;
  clientName: string | null;
  clientUri: string | null;
  clientIcon: string | null;
  organization: { id: string; name: string } | null;
  scopes: string[];
  createdAt: Date;
  /** Last token issued or refreshed for this triplet since the consent, from the audit log. */
  lastUsedAt: Date | null;
}

/** Upper bound of one listing: a user has one consent per client and organization. */
export const MAX_LISTED_CONSENTS = 500;

/**
 * The consents of one user, most recent first. The last use comes from the `oauth.token.issued`
 * and `oauth.token.refreshed` audit events of the triplet (no extra column): the newest one is
 * found through the actor index, newest rows first.
 */
export async function listUserConsents(db: Executor, userId: string): Promise<OAuthConsentRecord[]> {
  const lastUsedAt = sql<Date | string | null>`(
    select a.created_at from audit_events a
    where a.actor_user_id = ${oauthConsent.userId}
      and a.client_id = ${oauthConsent.clientId}
      and a.organization_id::text is not distinct from ${oauthConsent.referenceId}
      and a.action in ('oauth.token.issued', 'oauth.token.refreshed')
      and a.outcome = 'success'
      and a.created_at >= ${oauthConsent.createdAt}
    order by a.created_at desc
    limit 1
  )`;
  const rows = await db
    .select({
      id: oauthConsent.id,
      clientId: oauthConsent.clientId,
      clientName: oauthClient.name,
      clientUri: oauthClient.uri,
      clientIcon: oauthClient.icon,
      organizationId: organizations.id,
      organizationName: organizations.name,
      scopes: oauthConsent.scopes,
      createdAt: oauthConsent.createdAt,
      lastUsedAt,
    })
    .from(oauthConsent)
    .innerJoin(oauthClient, eq(oauthClient.clientId, oauthConsent.clientId))
    .leftJoin(organizations, sql`${organizations.id}::text = ${oauthConsent.referenceId}`)
    .where(eq(oauthConsent.userId, userId))
    .orderBy(desc(oauthConsent.createdAt), desc(oauthConsent.id))
    .limit(MAX_LISTED_CONSENTS);
  return rows.map(row => ({
    id: row.id,
    clientId: row.clientId,
    clientName: row.clientName,
    clientUri: row.clientUri,
    clientIcon: row.clientIcon,
    organization:
      row.organizationId && row.organizationName ? { id: row.organizationId, name: row.organizationName } : null,
    scopes: row.scopes,
    createdAt: row.createdAt,
    lastUsedAt: row.lastUsedAt === null ? null : new Date(row.lastUsedAt),
  }));
}

/** True when the user consented to the client for this organization (issuance check). */
export async function hasConsent(db: Executor, key: OAuthGrantKey): Promise<boolean> {
  const rows = await db.execute<{ found: boolean }>(sql`
    select exists(
      select 1 from oauth_consent
      where user_id = ${key.userId} and client_id = ${key.clientId}
        and reference_id is not distinct from ${key.organizationId}
    ) as found
  `);
  return rows[0]?.found === true;
}

/**
 * Deletes one consent of `userId` and, in the caller's transaction, the refresh token rows (every
 * family, rotated rows included) and revokes the stored access tokens of the same (user, client,
 * organization). Returns null when the user has no such consent (another user's consent included).
 *
 * The refresh rows are deleted, not marked revoked: Better Auth treats a revoked refresh token
 * presented again as a replay and deletes every family of the (client, user) pair, which would end
 * the consents of the user's other organizations at the RP's next refresh. An unknown token is a
 * plain `invalid_grant`. The user generation is bumped first, so a refresh rotation in flight drops
 * what it mints (V2-04); JWT access tokens are revoked by `jti` by the caller, which knows where
 * their IDs are indexed.
 */
export async function revokeUserConsent(
  tx: Executor,
  input: { userId: string; consentId: string; now: Date }
): Promise<{ grant: OAuthGrantKey; revokedRefreshFamilies: number } | null> {
  await bumpAuthGeneration(tx, input.userId);
  const [consent] = await tx
    .delete(oauthConsent)
    .where(and(eq(oauthConsent.id, input.consentId), eq(oauthConsent.userId, input.userId)))
    .returning({ clientId: oauthConsent.clientId, organizationId: oauthConsent.referenceId });
  if (!consent) return null;
  const grant: OAuthGrantKey = { userId: input.userId, ...consent };
  // One live row per family: rotated rows are already revoked.
  const refresh = await tx.execute<{ live: boolean }>(sql`
    delete from oauth_refresh_token
    where user_id = ${grant.userId} and client_id = ${grant.clientId}
      and reference_id is not distinct from ${grant.organizationId}
    returning (revoked is null and expires_at > ${input.now}) as live
  `);
  await tx.execute(sql`
    update oauth_access_token set revoked = ${input.now}
    where user_id = ${grant.userId} and client_id = ${grant.clientId}
      and reference_id is not distinct from ${grant.organizationId} and revoked is null
  `);
  return { grant, revokedRefreshFamilies: refresh.filter(row => row.live).length };
}
