import {
  evaluatePolicy,
  type PolicyConditionContext,
  type PolicyDecision,
  type PolicyStatement,
} from "@neotamia/permissions";
import { createLocalJWKSet, createRemoteJWKSet, customFetch, errors, jwtVerify, type JWTVerifyGetKey } from "jose";
import { assertScopes, parseAccessTokenClaims } from "./claims";
import { NTAuthError } from "./errors";
import { resolveOptions, type NTAuthOptions, type ResolvedNTAuthOptions } from "./options";
import { createPolicyLoader } from "./policies";
import type { NTAuthAccessTokenClaims, NTAuthRequestContext, NTAuthVerifier } from "./types";

/** RFC 6750 2.1 `b64token`; far longer than any NTAuth access token. */
const BEARER = /^Bearer +([A-Za-z0-9\-._~+/]+=*) *$/i;
const MAX_TOKEN_LENGTH = 8192;
/** Minimum time between two JWKS downloads caused by an unknown `kid` (spec 2.7: reload with cooldown). */
const JWKS_COOLDOWN_MS = 30_000;
const JWKS_CACHE_MAX_AGE_MS = 10 * 60_000;

/** `Authorization: Bearer <token>`; another scheme counts as no credentials (RFC 6750 3.1). */
export function bearerTokenOf(request: Request): string {
  const header = request.headers.get("authorization");
  if (header === null || !/^bearer(?: |$)/i.test(header.trimStart())) throw new NTAuthError("AUTHENTICATION_REQUIRED");
  const token = BEARER.exec(header.trim())?.[1];
  if (!token || token.length > MAX_TOKEN_LENGTH) {
    throw new NTAuthError("INVALID_TOKEN", { cause: new Error("malformed bearer credentials") });
  }
  return token;
}

/**
 * Key resolution. A failure to reach or read the JWKS is an NTAuth outage (`503`), not a bad token;
 * a token whose `kid` is still unknown after the reload is refused (`401`).
 */
function createKeyResolver(options: ResolvedNTAuthOptions): JWTVerifyGetKey {
  if (options.jwks) return createLocalJWKSet(options.jwks);
  const fetcher = options.fetch;
  const remote = createRemoteJWKSet(options.jwksUri, {
    timeoutDuration: options.timeoutMs,
    cooldownDuration: JWKS_COOLDOWN_MS,
    cacheMaxAge: JWKS_CACHE_MAX_AGE_MS,
    // A redirect would let another host answer for NTAuth's keys.
    [customFetch]: (url, init) => fetcher(url, { ...init, redirect: "manual" }),
  });
  return async (header, token) => {
    try {
      return await remote(header, token);
    } catch (error) {
      if (error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWKSMultipleMatchingKeys) throw error;
      if (error instanceof errors.JOSENotSupported) throw error;
      throw new NTAuthError("NTAUTH_UNAVAILABLE", { cause: error });
    }
  };
}

/** Statements (by `sid`, or position) with a condition on `service.environment`. */
function statementsUsingEnvironment(statements: readonly PolicyStatement[]): string[] {
  return statements.flatMap((statement, index) =>
    Object.values(statement.conditions ?? {}).some(entries => Object.hasOwn(entries ?? {}, "service.environment"))
      ? [statement.sid ?? `#${index}`]
      : []
  );
}

/**
 * Verifier of NTAuth access tokens (spec 2.7). `baseUrl` only builds URLs; `iss` is compared with
 * `issuer`, which defaults to `${baseUrl}/api/auth` (the issuer Better Auth puts in tokens).
 */
export function createNTAuthVerifier(input: NTAuthOptions): NTAuthVerifier {
  const options = resolveOptions(input);
  const getKey = createKeyResolver(options);
  const policies = createPolicyLoader(options);
  // Outside production `environment` may be absent (see `resolveOptions`): say so, once, as soon as
  // a policy depends on it, since every such condition is then undecidable (V2-17, NTAUTH-141).
  let environmentWarned = options.environment !== undefined;
  function warnMissingEnvironment(statements: readonly PolicyStatement[]) {
    if (environmentWarned) return;
    const sids = statementsUsingEnvironment(statements);
    if (sids.length === 0) return;
    environmentWarned = true;
    console.warn(
      `[@neotamia/elysia-auth] service "${options.service}": policy statements ${sids.join(", ")} use ` +
        "service.environment but the environment option is not set, so a Deny conditioned on it always " +
        "applies and an Allow conditioned on it never does. Set the environment option (required in production)."
    );
  }

  async function verify(token: string): Promise<{ claims: NTAuthAccessTokenClaims; scopes: string[] }> {
    let payload: Record<string, unknown>;
    try {
      ({ payload } = await jwtVerify(token, getKey, {
        algorithms: ["ES256"],
        typ: "at+jwt",
        issuer: options.issuer,
        // Membership test: `aud` also lists the userinfo endpoint when `openid` is granted.
        audience: options.audience,
        clockTolerance: options.clockToleranceSeconds,
        requiredClaims: ["exp", "iat"],
      }));
    } catch (error) {
      if (error instanceof NTAuthError) throw error;
      throw new NTAuthError("INVALID_TOKEN", { cause: error });
    }
    return parseAccessTokenClaims(payload, options, Math.floor(Date.now() / 1000));
  }

  return {
    async verifyAccessToken(token) {
      const { claims, scopes } = await verify(token);
      assertScopes(scopes, options.requiredScopes);
      return claims;
    },

    async authenticate(request) {
      const token = bearerTokenOf(request);
      const { claims, scopes } = await verify(token);
      assertScopes(scopes, options.requiredScopes);
      const effective = await policies.load(token, claims);
      warnMissingEnvironment(effective.statements);
      const conditionContext: PolicyConditionContext = {
        user: { ...effective.conditionContext.user },
        organization: { ...effective.conditionContext.organization },
        service: {
          key: effective.conditionContext.service.key,
          ...(options.environment === undefined ? {} : { environment: options.environment }),
        },
      };
      const can = (action: string, resource: string): PolicyDecision =>
        evaluatePolicy({ action, resource, context: conditionContext, statements: effective.statements });
      const context: NTAuthRequestContext = {
        claims,
        subject: claims.sub,
        organizationId: claims.organization_id,
        scopes: Object.freeze(scopes),
        policies: { etag: effective.etag, statements: effective.statements },
        conditionContext,
        can,
        authorize(action, resource) {
          const decision = can(action, resource);
          if (!decision.allowed) {
            throw new NTAuthError("FORBIDDEN", { cause: new Error(`policy decision: ${decision.reason}`) });
          }
        },
      };
      return context;
    },

    invalidate: scope => policies.invalidate(scope),
  };
}
