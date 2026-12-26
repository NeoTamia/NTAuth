import { POLICY_DOCUMENT_VERSION, validatePolicyDocument, type PolicyStatement } from "@neotamia/permissions";
import { NTAuthError } from "./errors";
import { LruCache } from "./lru";
import type { ResolvedNTAuthOptions } from "./options";
import type {
  NTAuthAccessTokenClaims,
  NTAuthConditionContext,
  NTAuthEffectivePolicies,
  NTAuthOrganizationRole,
} from "./types";

/** Spec 2.7: the cache is bounded in size as well as in time. */
export const POLICY_CACHE_MAX_ENTRIES = 10_000;
/** Far above any real answer (100 statements per policy); a larger body is refused unread. */
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_STATEMENTS = 5_000;
const ETAG_PATTERN = /^"[0-9a-f]{64}"$/;
const ROLES = new Set<string>(["owner", "admin", "member"] satisfies NTAuthOrganizationRole[]);

interface CacheEntry {
  etag: string;
  value: NTAuthEffectivePolicies;
  expiresAt: number;
}

function unavailable(reason: string, cause?: unknown): NTAuthError {
  return new NTAuthError("NTAUTH_UNAVAILABLE", { cause: new Error(`effective policies ${reason}`, { cause }) });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const entry of Object.values(value)) deepFreeze(entry);
    Object.freeze(value);
  }
  return value;
}

function parseConditionContext(input: unknown, claims: NTAuthAccessTokenClaims): NTAuthConditionContext {
  if (!isRecord(input) || !isRecord(input.user) || !isRecord(input.organization) || !isRecord(input.service)) {
    throw unavailable("lack their condition context");
  }
  const { user, organization, service } = input;
  if (
    user.id !== claims.sub ||
    typeof user.name !== "string" ||
    typeof user.email !== "string" ||
    typeof user.email_verified !== "boolean" ||
    organization.id !== claims.organization_id ||
    typeof organization.slug !== "string" ||
    typeof organization.role !== "string" ||
    !ROLES.has(organization.role) ||
    service.key !== claims.service
  ) {
    throw unavailable("have an invalid condition context");
  }
  return {
    user: { id: user.id, name: user.name, email: user.email, email_verified: user.email_verified },
    organization: {
      id: organization.id,
      slug: organization.slug,
      // Narrowed by the ROLES check above.
      role: organization.role as NTAuthOrganizationRole,
    },
    service: { key: service.key },
  };
}

function parseStatements(input: unknown, service: string): PolicyStatement[] {
  if (!Array.isArray(input) || input.length > MAX_STATEMENTS) throw unavailable("have invalid statements");
  // Effective statements merge several policies, so the 100-statement document limit does not apply
  // to the list: each statement is validated on its own, against the configured service.
  return input.map(statement => {
    const result = validatePolicyDocument(
      { version: POLICY_DOCUMENT_VERSION, statements: [statement] },
      { expectedService: service }
    );
    if (!result.ok) throw unavailable("have an invalid statement");
    return result.value.statements[0] as PolicyStatement;
  });
}

/**
 * Checks that the answer is about the token's subject, organization and service (a mismatch means a
 * proxy or cache served someone else's answer) and that every statement is valid. Unknown members
 * are ignored, so that NTAuth can add fields without breaking deployed resource servers.
 */
export function parseEffectivePolicies(
  body: unknown,
  etagHeader: string | null,
  claims: NTAuthAccessTokenClaims
): NTAuthEffectivePolicies {
  if (!isRecord(body)) throw unavailable("are not an object");
  const { etag } = body;
  if (typeof etag !== "string" || !ETAG_PATTERN.test(etag)) throw unavailable("have an invalid etag");
  // A compressing reverse proxy may weaken the header (RFC 9110 8.8.1); the body keeps the strong value.
  if (etagHeader !== null && etagHeader !== etag && etagHeader !== `W/${etag}`) {
    throw unavailable("have an etag header that differs from the body");
  }
  if (
    body.organizationId !== claims.organization_id ||
    body.service !== claims.service ||
    body.subjectUserId !== claims.sub ||
    !Array.isArray(body.policies)
  ) {
    throw unavailable("are not about the token's subject");
  }
  return deepFreeze({
    etag,
    statements: parseStatements(body.statements, claims.service),
    conditionContext: parseConditionContext(body.conditionContext, claims),
  });
}

async function readJson(response: Response): Promise<unknown> {
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > MAX_RESPONSE_BYTES) throw unavailable("are too large");
  const text = await response.text();
  if (text.length > MAX_RESPONSE_BYTES) throw unavailable("are too large");
  try {
    return JSON.parse(text);
  } catch (error) {
    throw unavailable("are not JSON", error);
  }
}

/** Runs `operation` (request and body) under one deadline; the signal aborts the request on expiry. */
async function withDeadline<T>(timeoutMs: number, operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const reason = unavailable(`timed out after ${timeoutMs} ms`);
      controller.abort(reason);
      reject(reason);
    }, timeoutMs);
  });
  try {
    return await Promise.race([operation(controller.signal), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

export interface PolicyLoader {
  load(token: string, claims: NTAuthAccessTokenClaims): Promise<NTAuthEffectivePolicies>;
  invalidate(scope?: { subject: string; organizationId: string }): void;
}

/**
 * Effective policies with a local cache per (subject, organization, service, token `jti`): within
 * the TTL no call is made; after it, the call sends `If-None-Match` and a `304` renews the entry. Any
 * failure denies access (`503 NTAUTH_UNAVAILABLE`): a stale entry is never served on error. The `jti`
 * is part of the key (V2-11): NTAuth checks the presented token on every call, so a token revoked on
 * its own can never ride on an entry another token of the same user keeps renewing.
 */
export function createPolicyLoader(
  options: Pick<ResolvedNTAuthOptions, "effectivePoliciesUrl" | "fetch" | "policyCacheTtlMs" | "service" | "timeoutMs">
): PolicyLoader {
  const cache = new LruCache<string, CacheEntry>(POLICY_CACHE_MAX_ENTRIES);
  const scopeOf = (subject: string, organizationId: string) =>
    JSON.stringify([subject, organizationId, options.service]);
  const keyOf = (claims: NTAuthAccessTokenClaims) => `${scopeOf(claims.sub, claims.organization_id)}${claims.jti}`;

  async function request(token: string, claims: NTAuthAccessTokenClaims, key: string, cached: CacheEntry | undefined) {
    const url = new URL(options.effectivePoliciesUrl);
    url.searchParams.set("organization_id", claims.organization_id);
    url.searchParams.set("service", claims.service);
    const headers = new Headers({ accept: "application/json", authorization: `Bearer ${token}` });
    if (cached) headers.set("if-none-match", cached.etag);

    return withDeadline(options.timeoutMs, async signal => {
      let response: Response;
      try {
        // `manual`: a redirect must not carry the bearer token anywhere; it counts as a failure.
        response = await options.fetch(url, { headers, signal, redirect: "manual" });
      } catch (error) {
        throw error instanceof NTAuthError ? error : unavailable("could not be fetched", error);
      }
      if (response.status === 304) {
        if (!cached) throw unavailable("answered 304 without a cached entry");
        return cached.value;
      }
      if (response.status === 401) {
        cache.delete(key);
        throw new NTAuthError("INVALID_TOKEN", { cause: new Error("NTAuth refused the access token") });
      }
      if (response.status === 403) {
        cache.delete(key);
        throw new NTAuthError("FORBIDDEN", { cause: new Error("NTAuth refused the effective policies") });
      }
      if (response.status !== 200) throw unavailable(`answered ${response.status}`);
      return parseEffectivePolicies(await readJson(response), response.headers.get("etag"), claims);
    });
  }

  return {
    async load(token, claims) {
      const key = keyOf(claims);
      const cached = cache.get(key);
      if (cached && Date.now() < cached.expiresAt) return cached.value;
      const value = await request(token, claims, key, cached);
      cache.set(key, { etag: value.etag, value, expiresAt: Date.now() + options.policyCacheTtlMs });
      return value;
    },
    invalidate(scope) {
      if (!scope) return cache.clear();
      const prefix = scopeOf(scope.subject, scope.organizationId);
      cache.deleteWhere(key => key.startsWith(prefix));
    },
  };
}
