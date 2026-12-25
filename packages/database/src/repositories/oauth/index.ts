// Owned by lot L4: NTAuth's own OAuth tables (authorization contexts, `jti` revocations) and read
// models of the Better Auth client tables. Nothing here knows a Better Auth internal format (code
// values, token hashes, signed queries): those live in apps/api/src/auth/oauth/better-auth-internals.ts
// (SEC-13).
import { and, asc, eq, gt, inArray, lte, sql } from "drizzle-orm";
import type { Executor } from "../../client";
import {
  oauthAuthorizationContexts,
  oauthClient,
  oauthClientResource,
  oauthTokenRevocations,
} from "../../schema/oauth";
import { organizations } from "../../schema/organizations";

export interface AuthorizationContextKey {
  sessionId: string;
  clientId: string;
  /** SHA-256 hex of the canonical authorization request (see `authorizationRequestHash`). */
  requestHash: string;
}

export interface StoredAuthorizationContext extends AuthorizationContextKey {
  id: string;
  userId: string;
  organizationId: string;
  expiresAt: Date;
}

/**
 * Records the organization chosen for one authorization request of one session (P7 step 5). A new
 * choice for the same request replaces the previous one, so going back to the selection page works.
 */
export async function saveAuthorizationContext(
  db: Executor,
  input: AuthorizationContextKey & { userId: string; organizationId: string; expiresAt: Date }
): Promise<StoredAuthorizationContext> {
  const [row] = await db
    .insert(oauthAuthorizationContexts)
    .values(input)
    .onConflictDoUpdate({
      target: [oauthAuthorizationContexts.sessionId, oauthAuthorizationContexts.requestHash],
      set: {
        organizationId: input.organizationId,
        clientId: input.clientId,
        userId: input.userId,
        expiresAt: input.expiresAt,
      },
    })
    .returning();
  if (!row) throw new Error("Authorization context upsert returned no row");
  return row;
}

/** The live context of this exact request, session and client; never one of another session or request. */
export async function findAuthorizationContext(
  db: Executor,
  key: AuthorizationContextKey,
  now: Date
): Promise<StoredAuthorizationContext | null> {
  const [row] = await db
    .select()
    .from(oauthAuthorizationContexts)
    .where(
      and(
        eq(oauthAuthorizationContexts.sessionId, key.sessionId),
        eq(oauthAuthorizationContexts.requestHash, key.requestHash),
        eq(oauthAuthorizationContexts.clientId, key.clientId),
        gt(oauthAuthorizationContexts.expiresAt, now)
      )
    )
    .limit(1);
  return row ?? null;
}

export async function organizationSummary(
  db: Executor,
  organizationId: string
): Promise<{ id: string; name: string } | null> {
  const [row] = await db
    .select({ id: organizations.id, name: organizations.name })
    .from(organizations)
    .where(eq(organizations.id, organizationId))
    .limit(1);
  return row ?? null;
}

export interface AccessTokenRevocation {
  jti: string;
  clientId: string;
  /** Null when the token carries no `sid` (offline_access refresh after its session ended). */
  sessionId: string | null;
  userId: string;
  expiresAt: Date;
}

/** Idempotent: revoking the same `jti` twice keeps one row (RFC 7009 answers 200 either way). */
export async function revokeAccessTokenJti(db: Executor, revocation: AccessTokenRevocation, now: Date): Promise<void> {
  await db
    .insert(oauthTokenRevocations)
    .values({ ...revocation, revokedAt: now })
    .onConflictDoNothing({ target: oauthTokenRevocations.jti });
}

/** Expired revocations are useless once the token itself expired; the worker also purges them (SEC-20). */
export async function purgeExpiredRevocations(db: Executor, now: Date): Promise<number> {
  const rows = await db
    .delete(oauthTokenRevocations)
    .where(lte(oauthTokenRevocations.expiresAt, now))
    .returning({ jti: oauthTokenRevocations.jti });
  return rows.length;
}

export interface OAuthClientRecord {
  clientId: string;
  name: string | null;
  uri: string | null;
  icon: string | null;
  /** IAM service key (`oauth_client.reference_id`). */
  service: string | null;
  confidential: boolean;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  scopes: string[];
  skipConsent: boolean;
  disabled: boolean;
  resources: string[];
  createdAt: Date;
  updatedAt: Date;
}

const clientColumns = {
  clientId: oauthClient.clientId,
  name: oauthClient.name,
  uri: oauthClient.uri,
  icon: oauthClient.icon,
  service: oauthClient.referenceId,
  tokenEndpointAuthMethod: oauthClient.tokenEndpointAuthMethod,
  redirectUris: oauthClient.redirectUris,
  postLogoutRedirectUris: oauthClient.postLogoutRedirectUris,
  scopes: oauthClient.scopes,
  skipConsent: oauthClient.skipConsent,
  disabled: oauthClient.disabled,
  createdAt: oauthClient.createdAt,
  updatedAt: oauthClient.updatedAt,
};

type ClientRow = { [K in keyof typeof clientColumns]: (typeof clientColumns)[K]["_"]["data"] | null };

async function withResources(db: Executor, rows: ClientRow[]): Promise<OAuthClientRecord[]> {
  const ids = rows.map(row => row.clientId).filter((id): id is string => id !== null);
  const links =
    ids.length === 0
      ? []
      : await db
          .select({ clientId: oauthClientResource.clientId, resource: oauthClientResource.resourceId })
          .from(oauthClientResource)
          .where(inArray(oauthClientResource.clientId, ids))
          .orderBy(asc(oauthClientResource.resourceId));
  return rows.map(row => ({
    clientId: row.clientId ?? "",
    name: row.name,
    uri: row.uri,
    icon: row.icon,
    service: row.service,
    confidential: row.tokenEndpointAuthMethod !== "none",
    redirectUris: row.redirectUris ?? [],
    postLogoutRedirectUris: row.postLogoutRedirectUris ?? [],
    scopes: row.scopes ?? [],
    skipConsent: row.skipConsent === true,
    disabled: row.disabled === true,
    resources: links.filter(link => link.clientId === row.clientId).map(link => link.resource),
    createdAt: row.createdAt ?? new Date(0),
    updatedAt: row.updatedAt ?? new Date(0),
  }));
}

/** Read model of one client; the secret hash is never selected. */
export async function findOAuthClient(db: Executor, clientId: string): Promise<OAuthClientRecord | null> {
  const rows = await db.select(clientColumns).from(oauthClient).where(eq(oauthClient.clientId, clientId)).limit(1);
  const [record] = await withResources(db, rows);
  return record ?? null;
}

/** Clients ordered by `client_id`, paginated by cursor (`client_id` of the last item). */
export async function listOAuthClients(
  db: Executor,
  page: { cursor?: string; limit: number }
): Promise<{ items: OAuthClientRecord[]; nextCursor: string | null }> {
  const rows = await db
    .select(clientColumns)
    .from(oauthClient)
    .where(page.cursor ? gt(oauthClient.clientId, page.cursor) : undefined)
    .orderBy(asc(oauthClient.clientId))
    .limit(page.limit + 1);
  const items = await withResources(db, rows.slice(0, page.limit));
  return { items, nextCursor: rows.length > page.limit ? (items.at(-1)?.clientId ?? null) : null };
}

/** Binds a client to its IAM service (`reference_id`), which Better Auth's admin endpoint cannot set. */
export async function setOAuthClientService(db: Executor, clientId: string, service: string): Promise<void> {
  await db.update(oauthClient).set({ referenceId: service }).where(eq(oauthClient.clientId, clientId));
}

export async function oauthClientExists(db: Executor, clientId: string): Promise<boolean> {
  const rows = await db.execute<{ found: boolean }>(
    sql`select exists(select 1 from oauth_client where client_id = ${clientId}) as found`
  );
  return rows[0]?.found === true;
}

/** Status of a user account, for the token issuance checks (P8, SEC-24). */
export async function userStatus(db: Executor, userId: string): Promise<string | null> {
  const rows = await db.execute<{ status: string }>(sql`select status from "user" where id = ${userId}`);
  return rows[0]?.status ?? null;
}

export {
  MAX_LISTED_CONSENTS,
  hasConsent,
  listUserConsents,
  revokeUserConsent,
  type OAuthConsentRecord,
  type OAuthGrantKey,
} from "./consents";

// The NTScout seed lives in src/seed-ntscout.ts (its CLI entry point); exposed here for the API tests.
export { NTSCOUT_CLIENT_ID, seedNtscout, type SeedNtscoutInput, type SeedNtscoutResult } from "../../seed-ntscout";
