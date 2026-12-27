// NTAuth's layer around the Better Auth OAuth endpoints, as a Better Auth plugin placed before
// `oauthProvider` (its `onRequest` runs first). It replaces the v1 audited proxy:
// - discovery filtered to what NTAuth serves, discovery and JWKS with public caching (SEC-17, SEC-35);
// - userinfo refuses revoked tokens and ended sessions (SEC-01: issuer from AUTH_BASE_URL only);
// - revocation of a JWT access token is persisted by `jti` (Better Auth cannot revoke JWTs);
// - a replayed code also revokes the access tokens issued from it (RFC 6749 4.1.2);
// - a refresh rotation that overlaps a revocation of the user drops what it minted (V2-04);
// - access tokens are also indexed per (user, client, organization), for the consent revocation;
// - every protocol outcome is audited with the server request ID (SEC-06, P7 step 12).
import { APIError, type BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, isAPIError } from "better-auth/api";
import { readAuthGeneration, settledAuthGeneration } from "@neotamia/ntauth-database";
import type { Executor } from "@neotamia/ntauth-database";
import { revokeAccessTokenJti, type OAuthGrantKey } from "@neotamia/ntauth-database/repositories/oauth";
import type { JWTPayload } from "jose";
import { recordOAuthEvent } from "./audit";
import {
  currentAuthorizationRequest,
  isClientDisabledSettled,
  readAuthorizationCode,
  readRefreshToken,
  revokeRefreshTokenRow,
  storedTokenHash,
  type AuthorizationCodeGrant,
  type RefreshTokenRecord,
} from "./better-auth-internals";
import { OAUTH_LIFETIMES, OAUTH_PAGES } from "./config";
import type { OAuthBinding, OAuthRuntime } from "./context";
import { filterDiscoveryDocument, publicCacheResponse } from "./discovery";
import { serviceOfClient } from "./organization";

export const NTAUTH_OAUTH_PLUGIN_ID = "ntauth-oauth";

const DISCOVERY_PATHS = new Map([
  ["/api/auth/.well-known/openid-configuration", "/api/auth/.well-known/openid-configuration"],
  ["/.well-known/openid-configuration", "/api/auth/.well-known/openid-configuration"],
  ["/.well-known/oauth-authorization-server/api/auth", "/.well-known/oauth-authorization-server/api/auth"],
]);
const JWKS_PATH = "/api/auth/jwks";
/** JWT IDs of access tokens issued from one authorization code, kept for the code-replay revocation. */
const CODE_TOKENS_PREFIX = "ntauth:oauth:code-tokens:";
/** JWT IDs of the live access tokens of one (user, client, organization), for the consent revocation. */
const GRANT_TOKENS_PREFIX = "ntauth:oauth:grant-tokens:";

type Returned = unknown;

interface TokenRequestState {
  grantType: string | undefined;
  clientId: string | undefined;
  code?: AuthorizationCodeGrant | null;
  codeId?: string;
  refresh?: RefreshTokenRecord | null;
  /** `user.auth_generation` of the code's or refresh token's user before the exchange (V2-04). */
  generation?: number;
}

/** Structural check: the provider throws the `@better-auth/core` class, not this package's copy. */
function isApiError(value: unknown): value is APIError {
  return isAPIError(value);
}

function errorCodeOf(returned: Returned): string | undefined {
  if (!isApiError(returned)) return undefined;
  const body = returned.body as { error?: unknown; code?: unknown } | undefined;
  if (typeof body?.error === "string") return body.error;
  return typeof body?.code === "string" ? body.code : returned.status.toString();
}

/** Target of a redirecting answer: `302` (navigation) or `{ redirect: true, url }` (fetch). */
function redirectTarget(returned: Returned): string | undefined {
  if (isApiError(returned)) {
    const headers = returned.headers as Headers | Record<string, string> | undefined;
    const location = headers instanceof Headers ? headers.get("location") : headers?.location;
    return typeof location === "string" ? location : undefined;
  }
  if (returned && typeof returned === "object" && (returned as { redirect?: unknown }).redirect === true) {
    const url = (returned as { url?: unknown }).url;
    return typeof url === "string" ? url : undefined;
  }
  return undefined;
}

function redirectError(target: string | undefined): string | undefined {
  if (!target) return undefined;
  const url = URL.parse(target, "https://ntauth.invalid");
  return url?.searchParams.get("error") ?? undefined;
}

function isRedirect(returned: Returned): boolean {
  return isApiError(returned) && returned.status === "FOUND";
}

function basicClientId(headers: Headers | undefined): string | undefined {
  const header = headers?.get("authorization");
  const match = header ? /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header) : null;
  if (!match?.[1]) return undefined;
  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  return separator > 0 ? decodeURIComponent(decoded.slice(0, separator)) : undefined;
}

/**
 * The client of a token or revocation request, as Better Auth authenticates it: the Basic header
 * first, then the body (V2-06). A body `client_id` naming another client than the Basic one is
 * refused (`invalid_request`) instead of being trusted by the audit and the `jti` revocation.
 */
function requestClientId(context: { body?: unknown; headers?: Headers }): string | undefined {
  const basic = basicClientId(context.headers);
  const fromBody = stringField(bodyOf(context), "client_id");
  if (basic && fromBody && basic !== fromBody) {
    throw new APIError("BAD_REQUEST", {
      error: "invalid_request",
      error_description: "client_id does not match the authenticated client",
    });
  }
  return basic ?? fromBody;
}

function tokenTypeHint(hint: string | undefined): "access_token" | "refresh_token" | "unknown" {
  if (hint === undefined) return "refresh_token";
  return hint === "access_token" || hint === "refresh_token" ? hint : "unknown";
}

function bodyOf(context: { body?: unknown }): Record<string, unknown> {
  return context.body && typeof context.body === "object" ? (context.body as Record<string, unknown>) : {};
}

function stringField(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function invalidToken(): APIError {
  return new APIError(
    "UNAUTHORIZED",
    { error: "invalid_token", error_description: "invalid access token" },
    { "WWW-Authenticate": 'Bearer error="invalid_token"' }
  );
}

async function rememberCodeToken(runtime: OAuthRuntime, codeId: string, payload: JWTPayload): Promise<void> {
  if (typeof payload.jti !== "string" || typeof payload.exp !== "number") return;
  const key = `${CODE_TOKENS_PREFIX}${codeId}`;
  const token = JSON.stringify({ jti: payload.jti, exp: payload.exp, sid: payload.sid, sub: payload.sub });
  try {
    await runtime.redis.send("ZADD", [key, String(payload.exp), token]);
    await runtime.redis.send("EXPIRE", [key, String(31 * 24 * 60 * 60)]);
  } catch {
    // Redis down: the replay still revokes the refresh family; only this access token lives on (15 min).
    runtime.logger.warn("oauth.code_tokens.unavailable");
  }
}

async function revokeCodeTokens(runtime: OAuthRuntime, codeId: string, clientId: string): Promise<number> {
  const nowSeconds = Math.floor(runtime.clock.now().getTime() / 1000);
  let entries: string[] = [];
  try {
    entries = (await runtime.redis.send("ZRANGEBYSCORE", [
      `${CODE_TOKENS_PREFIX}${codeId}`,
      String(nowSeconds),
      "+inf",
    ])) as string[];
  } catch {
    runtime.logger.warn("oauth.code_tokens.unavailable");
  }
  let revoked = 0;
  for (const entry of entries) {
    const token = JSON.parse(entry) as { jti: string; exp: number; sid?: unknown; sub?: unknown };
    if ((token.sid !== undefined && typeof token.sid !== "string") || typeof token.sub !== "string") continue;
    const sessionId = typeof token.sid === "string" ? token.sid : null;
    // oxlint-disable-next-line eslint/no-await-in-loop -- a few tokens per code at most.
    await revokeAccessTokenJti(
      runtime.db,
      { jti: token.jti, clientId, sessionId, userId: token.sub, expiresAt: new Date(token.exp * 1000) },
      runtime.clock.now()
    );
    revoked += 1;
  }
  return revoked;
}

/** User, client and organization IDs never contain `:` (UserIdSchema, client ID pattern, UUID). */
function grantTokensKey(grant: OAuthGrantKey): string {
  return `${GRANT_TOKENS_PREFIX}${grant.userId}:${grant.clientId}:${grant.organizationId ?? "-"}`;
}

/**
 * Indexes a minted access token under its triplet before anything else can revoke it, so that a
 * consent revocation committed afterwards finds it. Expired entries are dropped on the way: an
 * offline family refreshed for months keeps one entry per live token only.
 */
async function rememberGrantToken(runtime: OAuthRuntime, grant: OAuthGrantKey, payload: JWTPayload): Promise<void> {
  if (typeof payload.jti !== "string" || typeof payload.exp !== "number") return;
  const key = grantTokensKey(grant);
  const token = JSON.stringify({ jti: payload.jti, exp: payload.exp, sid: payload.sid, sub: payload.sub });
  const nowSeconds = Math.floor(runtime.clock.now().getTime() / 1000);
  try {
    await runtime.redis.send("ZADD", [key, String(payload.exp), token]);
    await runtime.redis.send("ZREMRANGEBYSCORE", [key, "-inf", `(${nowSeconds}`]);
    await runtime.redis.send("EXPIRE", [key, String(OAUTH_LIFETIMES.accessTokenExpiresIn + 60)]);
  } catch {
    // Redis down: a consent revocation still ends the families; this token lives on (15 min at most).
    runtime.logger.warn("oauth.grant_tokens.unavailable");
  }
}

/**
 * Revokes by `jti` (with `executor`, the revocation's transaction) every unexpired access token
 * indexed for the triplet. Returns how many were revoked; 0 when Redis is unavailable.
 */
export async function revokeGrantTokens(
  runtime: Pick<OAuthRuntime, "redis" | "clock" | "logger">,
  executor: Executor,
  grant: OAuthGrantKey
): Promise<number> {
  const now = runtime.clock.now();
  let entries: string[] = [];
  try {
    entries = (await runtime.redis.send("ZRANGEBYSCORE", [
      grantTokensKey(grant),
      String(Math.floor(now.getTime() / 1000)),
      "+inf",
    ])) as string[];
  } catch {
    runtime.logger.warn("oauth.grant_tokens.unavailable");
  }
  let revoked = 0;
  for (const entry of entries) {
    const token = JSON.parse(entry) as { jti: string; exp: number; sid?: unknown };
    // oxlint-disable-next-line eslint/no-await-in-loop -- one row per live token of the triplet.
    await revokeAccessTokenJti(
      executor,
      {
        jti: token.jti,
        clientId: grant.clientId,
        sessionId: typeof token.sid === "string" ? token.sid : null,
        userId: grant.userId,
        expiresAt: new Date(token.exp * 1000),
      },
      now
    );
    revoked += 1;
  }
  return revoked;
}

/**
 * A revocation of the user committed while this refresh rotated (V2-04): the successor row escaped
 * its UPDATE, so it is revoked here, with the access token minted next to it.
 */
async function dropMintedTokens(
  runtime: OAuthRuntime,
  presented: { clientId: string; userId: string },
  minted: unknown,
  payload: JWTPayload | undefined
): Promise<void> {
  const now = runtime.clock.now();
  const successor = typeof minted === "string" ? await readRefreshToken(runtime.db, minted) : null;
  if (successor) await revokeRefreshTokenRow(runtime.db, successor.id, now);
  if (typeof payload?.jti === "string" && typeof payload.exp === "number") {
    await revokeAccessTokenJti(
      runtime.db,
      {
        jti: payload.jti,
        clientId: presented.clientId,
        sessionId: typeof payload.sid === "string" ? payload.sid : null,
        userId: presented.userId,
        expiresAt: new Date(payload.exp * 1000),
      },
      now
    );
  }
}

/** The answers Better Auth gives for a revoked grant or a disabled client (RFC 6749 5.2). */
function tokenError(error: "invalid_grant" | "invalid_client"): Response {
  return Response.json(
    { error, error_description: error === "invalid_grant" ? "invalid grant" : "client is disabled" },
    { status: 400, headers: { "cache-control": "no-store", pragma: "no-cache" } }
  );
}

function decodePayload(token: unknown): JWTPayload | undefined {
  if (typeof token !== "string") return undefined;
  const part = token.split(".")[1];
  if (!part) return undefined;
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as JWTPayload;
  } catch {
    return undefined;
  }
}

export function createProtocolPlugin(binding: OAuthBinding): BetterAuthPlugin {
  const internalRequests = new WeakSet<Request>();
  const tokenRequests = new WeakMap<Request, TokenRequestState>();
  const logoutHints = new WeakMap<Request, { userId: string; clientId: string | undefined }>();

  async function proxied(runtime: OAuthRuntime, innerPath: string): Promise<Response> {
    const inner = new Request(new URL(innerPath, runtime.publicOrigin), {
      method: "GET",
      headers: { accept: "application/json" },
    });
    internalRequests.add(inner);
    return runtime.auth.handler(inner);
  }

  return {
    id: NTAUTH_OAUTH_PLUGIN_ID,
    init(context) {
      // Non-redirectable authorization errors go to the web /error page (spec 5.2), on the public origin.
      return { options: { onAPIError: { errorURL: `${new URL(context.baseURL).origin}${OAUTH_PAGES.error}` } } };
    },
    async onRequest(request) {
      if (internalRequests.has(request)) return undefined;
      const path = new URL(request.url).pathname;
      const innerPath = DISCOVERY_PATHS.get(path) ?? (path === JWKS_PATH ? JWKS_PATH : undefined);
      if (!innerPath) return undefined;
      if (request.method !== "GET" && request.method !== "HEAD") {
        return { response: new Response(null, { status: 405, headers: { allow: "GET, HEAD" } }) };
      }
      if (!binding.bound) return { response: new Response(null, { status: 503 }) };
      const runtime = binding.runtime;
      const response = await proxied(runtime, innerPath);
      if (!response.ok) return { response };
      const document = (await response.json()) as Record<string, unknown>;
      const body = innerPath === JWKS_PATH ? document : filterDiscoveryDocument(document);
      return { response: publicCacheResponse(request, body) };
    },
    hooks: {
      before: [
        {
          matcher: context => context.path === "/oauth2/token",
          handler: createAuthMiddleware(async context => {
            if (!context.request || !binding.bound) return;
            const runtime = binding.runtime;
            const body = bodyOf(context);
            const state: TokenRequestState = {
              grantType: stringField(body, "grant_type"),
              clientId: requestClientId(context),
            };
            const code = stringField(body, "code");
            const refresh = stringField(body, "refresh_token");
            if (state.grantType === "authorization_code" && code) {
              state.codeId = storedTokenHash(code);
              state.code = await readAuthorizationCode(runtime.db, code);
              // A consent revocation overlapping the exchange drops what it mints, like a refresh.
              if (state.code) state.generation = await readAuthGeneration(runtime.db, state.code.userId);
            } else if (state.grantType === "refresh_token" && refresh) {
              state.refresh = await readRefreshToken(runtime.db, refresh);
              if (state.refresh && !state.refresh.revoked) {
                state.generation = await readAuthGeneration(runtime.db, state.refresh.userId);
              }
            }
            tokenRequests.set(context.request, state);
          }),
        },
        {
          matcher: context => context.path === "/oauth2/revoke",
          handler: createAuthMiddleware(async context => {
            requestClientId(context);
          }),
        },
        {
          matcher: context => context.path === "/oauth2/userinfo",
          handler: createAuthMiddleware(async context => {
            if (!binding.bound) throw invalidToken();
            const runtime = binding.runtime;
            // Any Authorization header must be a well-formed Bearer (V2-13): Better Auth also reads a
            // bare token or another scheme, which would skip the checks below.
            const header = context.headers?.get("authorization");
            const bearer =
              header === null || header === undefined ? undefined : /^Bearer +([^\s]+)$/i.exec(header)?.[1];
            if (header !== null && header !== undefined && !bearer) throw invalidToken();
            const token = bearer ?? stringField(bodyOf(context), "access_token");
            if (!token) return;
            let payload: JWTPayload;
            try {
              payload = await runtime.verifier.verifySignature(token, { typ: "at+jwt" });
            } catch {
              throw invalidToken();
            }
            const claims = payload as Record<string, unknown>;
            const { sid, sub, jti, client_id: clientId, organization_id: organizationId, scope, iat } = claims;
            if (
              (sid !== undefined && typeof sid !== "string") ||
              typeof iat !== "number" ||
              typeof sub !== "string" ||
              typeof jti !== "string" ||
              typeof clientId !== "string" ||
              typeof organizationId !== "string" ||
              typeof scope !== "string"
            ) {
              throw invalidToken();
            }
            const active = await runtime.verifier.isActive({
              ...(sid === undefined ? {} : { sid }),
              sub,
              jti,
              client_id: clientId,
              organization_id: organizationId,
              scope,
              iat,
            });
            if (!active) throw invalidToken();
          }),
        },
        {
          matcher: context => context.path === "/oauth2/end-session",
          handler: createAuthMiddleware(async context => {
            if (!context.request || !binding.bound) return;
            const hint = new URL(context.request.url).searchParams.get("id_token_hint");
            if (!hint) return;
            try {
              const payload = await binding.runtime.verifier.verifySignature(hint);
              const audience = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
              if (typeof payload.sub === "string") {
                logoutHints.set(context.request, { userId: payload.sub, clientId: audience });
              }
            } catch {
              // Better Auth refuses the hint itself; nothing to audit as a logout.
            }
          }),
        },
      ],
      after: [
        {
          matcher: context => context.path === "/oauth2/authorize",
          handler: createAuthMiddleware(async context => {
            // Only the browser's own authorize request; Better Auth re-dispatches authorize after
            // sign-in, continue and consent, which are audited on their own endpoints.
            if (!context.request || !binding.bound) return;
            if (!new URL(context.request.url).pathname.endsWith("/oauth2/authorize")) return;
            const runtime = binding.runtime;
            const query = new URL(context.request.url).searchParams;
            const clientId = query.get("client_id") ?? "unknown";
            const returned = context.context.returned;
            const target = redirectTarget(returned);
            const error =
              redirectError(target) ??
              (isRedirect(returned) || !isApiError(returned) ? undefined : errorCodeOf(returned));
            const userId = context.context.session?.user.id ?? null;
            await recordOAuthEvent(runtime, {
              action: "oauth.authorize",
              outcome: error ? "denied" : "success",
              actor: { type: "client", clientId, userId },
              resourceType: "oauth_authorization",
              service: await serviceOfClient(runtime, clientId).catch(() => null),
              metadata: { error, prompt: query.get("prompt") ?? undefined },
              request: context.request,
            });
          }),
        },
        {
          matcher: context => context.path === "/oauth2/consent",
          handler: createAuthMiddleware(async context => {
            if (!binding.bound) return;
            const runtime = binding.runtime;
            const returned = context.context.returned;
            const session = context.context.session;
            if (!session || (isApiError(returned) && !isRedirect(returned))) return;
            const request = await currentAuthorizationRequest();
            const accepted = bodyOf(context).accept === true;
            const error = redirectError(redirectTarget(returned));
            if (accepted && error) return;
            await recordOAuthEvent(runtime, {
              action: accepted ? "oauth.consent.granted" : "oauth.consent.denied",
              outcome: accepted ? "success" : "denied",
              actor: { type: "user", userId: session.user.id },
              resourceType: "oauth_consent",
              resourceId: request?.clientId ?? null,
              service: request ? await serviceOfClient(runtime, request.clientId) : null,
              ...(accepted
                ? {
                    metadata: {
                      scopes: (stringField(bodyOf(context), "scope") ?? request?.scopes.join(" ")) || undefined,
                    },
                  }
                : {}),
              ...(context.request ? { request: context.request } : {}),
            });
          }),
        },
        {
          matcher: context => context.path === "/oauth2/token",
          handler: createAuthMiddleware(async context => {
            if (!context.request || !binding.bound) return;
            const runtime = binding.runtime;
            const state = tokenRequests.get(context.request);
            if (!state) return;
            const returned = context.context.returned;
            const clientId = state.clientId ?? "unknown";
            const service = await serviceOfClient(runtime, clientId).catch(() => null);
            const userId = state.code?.userId ?? state.refresh?.userId ?? null;
            const organizationId = state.code?.organizationId ?? state.refresh?.organizationId ?? null;
            const base = {
              actor: { type: "client" as const, clientId, userId },
              resourceType: "oauth_token",
              organizationId,
              service,
              request: context.request,
            };
            if (!isApiError(returned)) {
              const tokens = (returned ?? {}) as { access_token?: unknown; refresh_token?: unknown; scope?: unknown };
              const payload = decodePayload(tokens.access_token);
              const holder = state.refresh ?? state.code;
              // Indexed before the checks below: a revocation they do not see finds it (NTAUTH-138).
              if (holder && payload) await rememberGrantToken(runtime, holder, payload);
              // Waits for a revocation of the user (V2-04) or a disabling of the client (V2-12) still
              // in flight, then drops what was minted across it.
              const revoked =
                holder && state.generation !== undefined
                  ? (await settledAuthGeneration(runtime.db, holder.userId)) !== state.generation
                  : false;
              const disabled = !revoked && holder ? await isClientDisabledSettled(runtime.db, holder.clientId) : false;
              if (holder && (revoked || disabled)) {
                await dropMintedTokens(runtime, holder, tokens.refresh_token, payload);
                const error = disabled ? "invalid_client" : "invalid_grant";
                await recordOAuthEvent(runtime, {
                  ...base,
                  action: "oauth.token.denied",
                  outcome: "denied",
                  metadata: { grantType: state.grantType, error },
                });
                return tokenError(error);
              }
              const codeId = state.codeId ?? state.refresh?.authorizationCodeId ?? undefined;
              if (payload && codeId) await rememberCodeToken(runtime, codeId, payload);
              const scopes = typeof tokens.scope === "string" ? tokens.scope : undefined;
              await recordOAuthEvent(runtime, {
                ...base,
                ...(state.grantType === "refresh_token"
                  ? { action: "oauth.token.refreshed" as const, metadata: { scopes } }
                  : { action: "oauth.token.issued" as const, metadata: { grantType: state.grantType, scopes } }),
                outcome: "success",
                resourceId: typeof payload?.jti === "string" ? payload.jti : null,
              });
              return;
            }
            const error = errorCodeOf(returned);
            if (state.grantType === "refresh_token" && state.refresh?.revoked && state.refresh.clientId === clientId) {
              await recordOAuthEvent(runtime, {
                ...base,
                action: "oauth.refresh.replay_detected",
                outcome: "denied",
                resourceId: state.refresh.id,
              });
              return;
            }
            let revokedTokens: number | undefined;
            if (
              state.grantType === "authorization_code" &&
              state.codeId &&
              state.code === null &&
              error === "invalid_grant"
            ) {
              revokedTokens = await revokeCodeTokens(runtime, state.codeId, clientId);
            }
            await recordOAuthEvent(runtime, {
              ...base,
              action: "oauth.token.denied",
              outcome: "denied",
              metadata: { grantType: state.grantType, error },
            });
            if (revokedTokens) {
              await recordOAuthEvent(runtime, {
                ...base,
                action: "oauth.refresh.replay_detected",
                outcome: "denied",
                resourceId: state.codeId,
                metadata: { revokedTokens },
              });
            }
          }),
        },
        {
          matcher: context => context.path === "/oauth2/revoke",
          handler: createAuthMiddleware(async context => {
            if (!binding.bound) return;
            const runtime = binding.runtime;
            const returned = context.context.returned;
            const body = bodyOf(context);
            // The before-hook refused a body client_id that differs from the Basic one.
            const clientId = basicClientId(context.headers) ?? stringField(body, "client_id");
            const token = stringField(body, "token");
            const base = {
              actor: { type: "client" as const, clientId: clientId ?? "unknown" },
              resourceType: "oauth_token",
              ...(context.request ? { request: context.request } : {}),
            };
            if (!isApiError(returned)) {
              await recordOAuthEvent(runtime, {
                ...base,
                action: "oauth.token.revoked",
                outcome: "success",
                // Only a known hint is recorded (V2-14): the value comes from the client.
                metadata: { tokenType: tokenTypeHint(stringField(body, "token_type_hint")) },
              });
              return;
            }
            const error = errorCodeOf(returned);
            // Client authentication failures and a missing token keep their error.
            if (!token || !clientId || error === "invalid_client" || returned.statusCode === 401) return;
            const idempotent = new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
            // Better Auth 1.7.32 answers 400 for an unknown or already revoked token (its `catch` never
            // matches); RFC 7009 2.2 wants 200. A Response, because the error status would be kept.
            if (error !== "unsupported_token_type") return idempotent;
            // `unsupported_token_type` comes only for a valid JWT of this issuer, after the client was
            // authenticated: persist the revocation of its `jti`.
            let payload: JWTPayload | undefined;
            try {
              payload = await runtime.verifier.verifySignature(token);
            } catch {
              payload = undefined;
            }
            const { jti, sid, sub, exp, client_id: tokenClient } = (payload ?? {}) as Record<string, unknown>;
            if (
              typeof jti === "string" &&
              (sid === undefined || typeof sid === "string") &&
              typeof sub === "string" &&
              typeof exp === "number" &&
              tokenClient === clientId
            ) {
              await revokeAccessTokenJti(
                runtime.db,
                {
                  jti,
                  clientId,
                  sessionId: typeof sid === "string" ? sid : null,
                  userId: sub,
                  expiresAt: new Date(exp * 1000),
                },
                runtime.clock.now()
              );
              await recordOAuthEvent(runtime, {
                ...base,
                actor: { type: "client", clientId, userId: sub },
                action: "oauth.token.revoked",
                outcome: "success",
                resourceId: jti,
                metadata: { tokenType: "access_token" },
              });
            }
            // RFC 7009 2.2: a token of another client is left alone, with the same 200 answer.
            return idempotent;
          }),
        },
        {
          matcher: context => context.path === "/oauth2/end-session",
          handler: createAuthMiddleware(async context => {
            if (!context.request || !binding.bound) return;
            const hint = logoutHints.get(context.request);
            const returned = context.context.returned;
            if (!hint || (isApiError(returned) && !isRedirect(returned))) return;
            await recordOAuthEvent(binding.runtime, {
              action: "oauth.logout",
              outcome: "success",
              actor: { type: "client", clientId: hint.clientId ?? "unknown", userId: hint.userId },
              resourceType: "oauth_session",
              metadata: { redirected: redirectTarget(returned) !== undefined },
              request: context.request,
            });
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}
