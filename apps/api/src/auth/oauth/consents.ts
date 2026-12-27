// The user's own OAuth consents (NTAUTH-138): listing and revocation. Revoking a consent ends every
// token of its (user, client, organization) at once, `offline_access` families included, with the
// existing mechanisms: the user generation (V2-04), revoked refresh rows and `jti` revocations.
import type { OAuthConsent } from "@neotamia/ntauth-contracts";
import { DomainError, recordAudit, withTransaction } from "@neotamia/ntauth-database";
import { listUserConsents, revokeUserConsent } from "@neotamia/ntauth-database/repositories/oauth";
import { isOAuthScope } from "@neotamia/permissions";
import type { OAuthRuntime } from "./context";
import { serviceOfClient } from "./organization";
import { revokeGrantTokens } from "./protocol";

export async function listConsents(runtime: OAuthRuntime, userId: string): Promise<OAuthConsent[]> {
  const records = await listUserConsents(runtime.db, userId);
  return records.map(record => ({
    id: record.id,
    client: {
      clientId: record.clientId,
      name: record.clientName ?? record.clientId,
      uri: record.clientUri,
      icon: record.clientIcon,
    },
    organization: record.organization,
    scopes: record.scopes.filter(isOAuthScope),
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
  }));
}

/**
 * Deletes the consent and revokes the triplet's refresh families, stored access tokens and indexed
 * JWT access tokens in one transaction, audited `oauth.consent.revoked`. Another user's consent,
 * or an unknown one, is `404` and changes nothing.
 */
export async function revokeConsent(
  runtime: OAuthRuntime,
  input: { userId: string; consentId: string; requestId: string }
): Promise<void> {
  const now = runtime.clock.now();
  await withTransaction(runtime.db, async tx => {
    const revoked = await revokeUserConsent(tx, { userId: input.userId, consentId: input.consentId, now });
    if (!revoked) throw new DomainError("NOT_FOUND");
    const revokedAccessTokens = await revokeGrantTokens(runtime, tx, revoked.grant);
    await recordAudit(tx, {
      action: "oauth.consent.revoked",
      outcome: "success",
      actor: { type: "user", userId: input.userId },
      requestId: input.requestId,
      resourceType: "oauth_consent",
      resourceId: revoked.grant.clientId,
      organizationId: revoked.grant.organizationId,
      service: await serviceOfClient(runtime, revoked.grant.clientId),
      metadata: { revokedRefreshFamilies: revoked.revokedRefreshFamilies, revokedAccessTokens },
    });
  });
}
