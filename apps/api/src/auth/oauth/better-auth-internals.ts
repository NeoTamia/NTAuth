// SEC-13: the only module that knows Better Auth 1.7.32 internal formats. Everything else in NTAuth
// goes through these functions, and tests/integration/oauth/internals-contract.integration.test.ts
// fails as soon as one of the formats below changes on an upgrade:
// - the signed `oauth_query`: authorization parameters, `exp` (seconds), `ba_iat` (milliseconds),
//   one `ba_param` per signed name, `ba_pl=<session id>` towards the consent page, and `sig`, an
//   HMAC-SHA256 (base64url) of the sorted query keyed with the first BETTER_AUTH_SECRETS entry;
// - the request state of the provider (`getOAuthProviderState().query`, the query without `sig`,
//   `exp`, `ba_iat` and `ba_pl`), the only context `postLogin` hooks can read;
// - authorization codes: a `verification` row whose identifier is the SHA-256 (base64url, no
//   padding) of the code and whose value is a JSON document with `userId`, `sessionId`,
//   `referenceId` and the original `query`;
// - refresh tokens: `ntauth_refresh_` prefix, stored as the same SHA-256 of the remainder;
// - signing keys: `jwks` rows with a public JWK in JSON and an encrypted private key envelope.
import { getOAuthProviderState, verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { schema, type Executor } from "@neotamia/ntauth-database";
import { createJwk } from "better-auth/plugins";
import { and, desc, eq, isNull } from "drizzle-orm";
import type { Auth } from "../better-auth";
import { OAUTH_PREFIXES, SIGNING_KEYS } from "./config";
import { notifySigningKeysChanged } from "./signing-key-events";

/** Added or removed by Better Auth along the flow, so never part of the request identity. */
const UNHASHED_PARAMETERS = new Set(["sig", "exp", "ba_iat", "ba_pl", "ba_param", "prompt"]);

function compare(left: string, right: string): number {
  if (left < right) return -1;
  return left > right ? 1 : 0;
}

/** Authorization parameters sorted by key then value, without the signature bookkeeping. */
export function canonicalAuthorizationRequest(query: string | URLSearchParams): URLSearchParams {
  const params = new URLSearchParams(query);
  const entries = [...params.entries()]
    .filter(([key]) => !UNHASHED_PARAMETERS.has(key))
    .toSorted(
      ([leftKey, leftValue], [rightKey, rightValue]) => compare(leftKey, rightKey) || compare(leftValue, rightValue)
    );
  return new URLSearchParams(entries);
}

/**
 * `oauth_authorization_contexts.request_hash`: SHA-256 hex of the canonical request. The page
 * (signed query) and the hooks (provider state) compute the same value for one authorization;
 * the client's `state` makes it unique per authorization.
 */
export function authorizationRequestHash(query: string | URLSearchParams): string {
  return new Bun.CryptoHasher("sha256").update(canonicalAuthorizationRequest(query).toString()).digest("hex");
}

export interface AuthorizationRequest {
  clientId: string;
  requestHash: string;
  scopes: string[];
  resources: string[];
  /** Optional `organization_id` preselection; never trusted without an eligibility check. */
  organizationHint: string | null;
  params: URLSearchParams;
}

function describeRequest(params: URLSearchParams): AuthorizationRequest | null {
  const clientId = params.get("client_id");
  if (!clientId) return null;
  return {
    clientId,
    requestHash: authorizationRequestHash(params),
    scopes: (params.get("scope") ?? "").split(" ").filter(Boolean),
    resources: params.getAll("resource"),
    organizationHint: params.get("organization_id"),
    params: canonicalAuthorizationRequest(params),
  };
}

/**
 * Verifies a signed query as a NTAuth page received it (including `sig`): signature with the
 * current secret, single `sig`, not expired. Returns null for anything else.
 */
export async function verifySignedAuthorizationRequest(
  auth: Auth,
  oauthQuery: string
): Promise<AuthorizationRequest | null> {
  const context = await auth.$context;
  const valid = await verifyOAuthQueryParams(oauthQuery, context.secret).catch(() => false);
  return valid ? describeRequest(new URLSearchParams(oauthQuery)) : null;
}

/** The authorization request Better Auth is processing, as `postLogin` hooks see it (no `sig`). */
export async function currentAuthorizationRequest(): Promise<AuthorizationRequest | null> {
  let query: string | undefined;
  try {
    query = (await getOAuthProviderState())?.query;
  } catch {
    // Outside a Better Auth request there is no provider state.
    return null;
  }
  return query ? describeRequest(new URLSearchParams(query)) : null;
}

/** `storeTokens: "hashed"`: SHA-256 of the token, base64url without padding. */
export function storedTokenHash(value: string): string {
  return new Bun.CryptoHasher("sha256").update(value).digest("base64url");
}

export interface AuthorizationCodeGrant {
  clientId: string;
  userId: string;
  sessionId: string;
  /** Organization bound by `consentReferenceId`. */
  organizationId: string | null;
  expiresAt: Date;
}

/** The pending authorization code behind a presented code, or null once consumed or unknown. */
export async function readAuthorizationCode(db: Executor, code: string): Promise<AuthorizationCodeGrant | null> {
  const [row] = await db
    .select({ value: schema.verification.value, expiresAt: schema.verification.expiresAt })
    .from(schema.verification)
    .where(eq(schema.verification.identifier, storedTokenHash(code)))
    .limit(1);
  if (!row) return null;
  let value: unknown;
  try {
    value = JSON.parse(row.value);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const query = (record.query ?? {}) as Record<string, unknown>;
  if (
    record.type !== "authorization_code" ||
    typeof record.userId !== "string" ||
    typeof record.sessionId !== "string"
  ) {
    return null;
  }
  return {
    clientId: typeof query.client_id === "string" ? query.client_id : "",
    userId: record.userId,
    sessionId: record.sessionId,
    organizationId: typeof record.referenceId === "string" ? record.referenceId : null,
    expiresAt: row.expiresAt,
  };
}

export interface RefreshTokenRecord {
  id: string;
  clientId: string;
  userId: string;
  organizationId: string | null;
  sessionId: string | null;
  /** `storedTokenHash` of the code that started the family. */
  authorizationCodeId: string | null;
  scopes: string[];
  revoked: boolean;
  expiresAt: Date;
}

/** The refresh token row behind a presented `ntauth_refresh_...` value, revoked or not. */
export async function readRefreshToken(db: Executor, presented: string): Promise<RefreshTokenRecord | null> {
  if (!presented.startsWith(OAUTH_PREFIXES.refreshToken)) return null;
  const hash = storedTokenHash(presented.slice(OAUTH_PREFIXES.refreshToken.length));
  const [row] = await db
    .select()
    .from(schema.oauthRefreshToken)
    .where(eq(schema.oauthRefreshToken.token, hash))
    .limit(1);
  if (!row) return null;
  return {
    id: row.id,
    clientId: row.clientId,
    userId: row.userId,
    organizationId: row.referenceId,
    sessionId: row.sessionId,
    authorizationCodeId: row.authorizationCodeId,
    scopes: row.scopes,
    revoked: row.revoked !== null,
    expiresAt: row.expiresAt,
  };
}

/**
 * Whether the client is disabled once a disabling still in flight has committed (FOR SHARE on its
 * row, which the disabling updates first): tokens minted meanwhile are dropped (V2-12).
 */
export async function isClientDisabledSettled(db: Executor, clientId: string): Promise<boolean> {
  const [row] = await db
    .select({ disabled: schema.oauthClient.disabled })
    .from(schema.oauthClient)
    .where(eq(schema.oauthClient.clientId, clientId))
    .for("share");
  return row?.disabled === true;
}

/** Revokes one refresh token row (a rotation successor that escaped a revocation, V2-04). */
export async function revokeRefreshTokenRow(db: Executor, id: string, at: Date): Promise<void> {
  await db
    .update(schema.oauthRefreshToken)
    .set({ revoked: at })
    .where(and(eq(schema.oauthRefreshToken.id, id), isNull(schema.oauthRefreshToken.revoked)));
}

export interface StoredSigningKey {
  kid: string;
  alg: string;
  publicJwk: JsonWebKey;
  createdAt: Date;
  /** End of signing use; the key stays published for the grace period after it. */
  expiresAt: Date | null;
}

/** Signing keys, newest first, without their private part. */
export async function readSigningKeys(db: Executor): Promise<StoredSigningKey[]> {
  const rows = await db
    .select({
      id: schema.jwks.id,
      publicKey: schema.jwks.publicKey,
      alg: schema.jwks.alg,
      createdAt: schema.jwks.createdAt,
      expiresAt: schema.jwks.expiresAt,
    })
    .from(schema.jwks)
    .orderBy(desc(schema.jwks.createdAt));
  return rows.map(row => ({
    kid: row.id,
    alg: row.alg ?? SIGNING_KEYS.alg,
    publicJwk: JSON.parse(row.publicKey) as JsonWebKey,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
  }));
}

/** Whether a key is still published (and accepted) at `now`: not past its signing end plus the grace. */
export function isSigningKeyPublished(key: { expiresAt: Date | null }, now: Date): boolean {
  return key.expiresAt === null || key.expiresAt.getTime() + SIGNING_KEYS.gracePeriodSeconds * 1000 > now.getTime();
}

/** Mints a new ES256 key with the `jwt` plugin's own code (encrypted with the current secret). */
export async function createSigningKey(auth: Auth): Promise<string> {
  const context = await auth.$context;
  const jwtOptions = context.getPlugin("jwt")?.options;
  // createJwk only reads `context` (adapter, secrets) from its endpoint context argument.
  const key = await createJwk({ context } as Parameters<typeof createJwk>[0], jwtOptions);
  notifySigningKeysChanged();
  return key.id;
}

/** Ends the signing use of a key now: Better Auth then signs with the newest key only. */
export async function retireSigningKey(db: Executor, kid: string, at: Date): Promise<void> {
  await db.update(schema.jwks).set({ expiresAt: at }).where(eq(schema.jwks.id, kid));
  notifySigningKeysChanged();
}

/**
 * Ends the signing use and the publication of a key now (emergency rotation, V2-03): its signing
 * end is moved back by the grace period, so Better Auth's JWKS and `isSigningKeyPublished` both
 * drop it immediately.
 */
export async function withdrawSigningKey(db: Executor, kid: string, at: Date): Promise<void> {
  const withdrawnAt = new Date(at.getTime() - SIGNING_KEYS.gracePeriodSeconds * 1000 - 1000);
  await db.update(schema.jwks).set({ expiresAt: withdrawnAt }).where(eq(schema.jwks.id, kid));
  notifySigningKeysChanged();
}

const SECRET_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/**
 * A confidential client secret as Better Auth issues and checks it: 32 random letters, stored as
 * the SHA-256 of the value without the `ntauth_client_` prefix (`storeClientSecret: "hashed"`).
 */
export function generateClientSecret(): { presented: string; stored: string } {
  // Rejection sampling: 208 is the largest multiple of 52 below 256, so every letter is equally likely.
  let secret = "";
  while (secret.length < 32) {
    for (const byte of crypto.getRandomValues(new Uint8Array(64))) {
      if (byte < 208 && secret.length < 32) secret += SECRET_ALPHABET[byte % SECRET_ALPHABET.length];
    }
  }
  return { presented: `${OAUTH_PREFIXES.clientSecret}${secret}`, stored: storedTokenHash(secret) };
}

/** Replaces the stored secret hash of a client (the plain value is returned to the caller once). */
export async function storeClientSecretHash(db: Executor, clientId: string, stored: string, at: Date): Promise<void> {
  await db
    .update(schema.oauthClient)
    .set({ clientSecret: stored, updatedAt: at })
    .where(eq(schema.oauthClient.clientId, clientId));
}
