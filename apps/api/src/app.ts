// Composition of the API (frozen after the socle). Order of the request hooks: server request ID
// and security headers (SEC-06, SEC-30), OAuth CORS, CSRF (SEC-07), rate limits (SEC-09), then the
// Better Auth whitelist (SEC-17) and the lot routes. Errors always leave through `problemOf` (SEC-18).
import { openapi } from "@elysia/openapi";
import { DomainError, isDenialAudited, recordAudit } from "@neotamia/ntauth-database";
import { Elysia, setupTypebox } from "elysia";
import { version } from "../package.json";
import { CORE_AUTH_PATHS, createAuthPathMatcher, type AuthPathRule } from "./auth/paths";
import { exceedsBodyLimit, MAX_REQUEST_BODY_BYTES, routeBodyLimit } from "./http/body-limits";
import { checkCsrf } from "./http/csrf";
import { problemFromError, problemOf } from "./http/problem";
import { beginRequest, requestContext, requestIdOf } from "./http/request-context";
import { isCanonicalPath, requestPath } from "./http/request-path";
import { oauthCorsHeaders, securityHeaders } from "./http/security-headers";
import { createRoutes, type RouteDependencies } from "./routes/registry";
import { resolveClientIp, type Cidr } from "./security/client-ip";
import type { RateLimiter, RateLimitRejection } from "./security/rate-limit";

// Routes use the shared TypeBox contracts instead of Elysia's `t`, so a bundled build would drop
// Elysia's implicit TypeBox registration and fail to compile validated routes.
setupTypebox();

export interface AppDependencies extends RouteDependencies {
  trustedOrigins: readonly string[];
  oauthCorsOrigins: readonly string[];
  trustedProxies: readonly Cidr[];
  rateLimiter: RateLimiter;
  /** Extra Better Auth paths from the OAuth extension (lot L4). */
  authPaths: readonly AuthPathRule[];
  openApiEnabled: boolean;
  readiness: () => Promise<{ database: boolean; redis: boolean }>;
  /** TCP peer of a request; injected by tests, which call `app.handle` without a server. */
  peerAddress?: (request: Request) => string | undefined;
}

/**
 * `rate_limit.locked` (SEC-27): once per subject and window, for the rules that lock one account or
 * one credential out. The subject stays out of the event (it is an email or a token). An audit
 * outage only costs the event, never the 429.
 */
async function auditLockout(deps: AppDependencies, requestId: string, rejection: RateLimitRejection): Promise<void> {
  try {
    await recordAudit(deps.db, {
      action: "rate_limit.locked",
      outcome: "denied",
      actor: { type: "system" },
      requestId,
      resourceType: "rate_limit",
      resourceId: rejection.ruleId,
      metadata: { rule: rejection.ruleId, retryAfterSeconds: rejection.retryAfterSeconds },
    });
  } catch {
    deps.logger.warn("audit.write_failed", { action: "rate_limit.locked" });
  }
}

/**
 * `authorization.denied` (SEC-27): a 403 FORBIDDEN refused to an authenticated user by a socle
 * guard (`requirePlatformAdmin`, `requireOrgRole`, `requireServiceOwner`) and not already audited by
 * its domain with the business action. Not recorded: 401 (no actor), 404 (an outsider learns
 * nothing, and enumeration must not fill the audit), 428 and 403 MFA_CHALLENGE_REQUIRED (the normal
 * step-up flow, audited by `mfa.challenge`).
 */
async function auditForbidden(
  deps: AppDependencies,
  request: Request,
  requestId: string,
  route: string
): Promise<void> {
  const actor = await deps.guards.requireSession(request).catch(() => null);
  if (!actor) return;
  await recordAudit(deps.db, {
    action: "authorization.denied",
    outcome: "denied",
    actor: { type: "user", userId: actor.userId },
    requestId,
    resourceType: "route",
    metadata: {
      errorCode: "FORBIDDEN",
      method: request.method,
      // The registered pattern (`/api/v1/users/:userId`): no identifier, no query.
      route,
    },
  }).catch(() => deps.logger.warn("audit.write_failed", { action: "authorization.denied" }));
}

/**
 * Route label of the request metrics (V2-16): the registered pattern, never the raw path, so
 * unknown paths cannot add series. Requests answered before routing (CSRF, rate limit, unknown or
 * non-canonical path) share `unmatched`; `/api/auth/*` keeps its whitelisted paths, a fixed set.
 */
function metricsRoute(
  matched: string | undefined,
  method: string,
  pathname: string,
  isAuthPathAllowed: (method: string, path: string) => boolean
): string {
  if (matched !== "/api/auth/*") return matched || "unmatched";
  return isAuthPathAllowed(method, pathname.slice("/api/auth".length)) ? pathname : "unmatched";
}

export function createApp(deps: AppDependencies) {
  const trustedOrigins = new Set(deps.trustedOrigins);
  const corsOrigins = new Set(deps.oauthCorsOrigins);
  const isAuthPathAllowed = createAuthPathMatcher([...CORE_AUTH_PATHS, ...deps.authPaths]);
  const docs = deps.openApiEnabled
    ? openapi({ documentation: { info: { title: "NTAuth API", version } } })
    : new Elysia({ name: "ntauth.openapi.disabled" });

  return (
    // `strictPath`: `/x/` is not `/x` (V2-01). Without it the router answers a trailing slash with
    // the handler of the canonical path, while the rules below compare the exact path.
    new Elysia({
      name: "ntauth.api",
      strictPath: true,
      // V2-NV1: Bun answers 413 above this, chunked bodies included, before any hook buffers them.
      serve: { maxRequestBodySize: MAX_REQUEST_BODY_BYTES },
    })
      .onRequest(async ({ request, set, server }) => {
        const pathname = requestPath(request);
        const peer = deps.peerAddress?.(request) ?? server?.requestIP(request)?.address;
        const ip = resolveClientIp(peer, request.headers.get("x-forwarded-for"), deps.trustedProxies);
        const { requestId } = beginRequest(request, ip);
        set.headers["x-request-id"] = requestId;
        Object.assign(set.headers, securityHeaders(pathname));
        // V2-01: a second spelling of a route would skip the CSRF guard or a rate limit.
        if (!isCanonicalPath(pathname)) return problemOf(requestId, "NOT_FOUND");

        const cors = oauthCorsHeaders(pathname, request.headers.get("origin"), corsOrigins);
        if (cors) Object.assign(set.headers, cors);
        if (request.method === "OPTIONS" && cors) return new Response(null, { status: 204 });

        const csrf = checkCsrf(request, pathname, trustedOrigins);
        if (csrf !== "allowed") return problemOf(requestId, csrf);

        // Before the rate limiter reads a body (V2-NV1), and at the size it reads a subject from (V2-08).
        const bodyLimit = Math.min(
          routeBodyLimit(pathname),
          deps.rateLimiter.maxBodyBytes({ request, pathname }) ?? Number.POSITIVE_INFINITY
        );
        // PARSE_ERROR: a dedicated 413 code would repeat in every route of the App type (about 50 KB).
        if (await exceedsBodyLimit(request, bodyLimit)) {
          return problemOf(requestId, "PARSE_ERROR", { detail: "Request body too large" });
        }

        const rejection = await deps.rateLimiter.check({ request, pathname, ip });
        if (rejection) {
          set.headers["retry-after"] = String(rejection.retryAfterSeconds);
          deps.metrics.increment("ntauth_rate_limit_rejections_total", "Requests rejected by rate limits", {
            rule: rejection.ruleId,
          });
          if (rejection.lockedNow) await auditLockout(deps, requestId, rejection);
          return problemOf(requestId, "RATE_LIMITED", { retryAfterSeconds: rejection.retryAfterSeconds });
        }
      })
      // `unknown` on purpose (NTAUTH-139): Elysia adds what an error hook returns to every status of
      // every route of the App type, which tripled its size and made each new code cost about 50 KB.
      // Clients read any failure as a catalogue problem (docs/v2/app-type.md).
      .onError(async ({ error, request, route }): Promise<unknown> => {
        const requestId = requestIdOf(request);
        if (error instanceof DomainError && error.code === "FORBIDDEN" && !isDenialAudited(error)) {
          await auditForbidden(deps, request, requestId, route ?? "unknown");
        }
        const mapped = problemFromError(requestId, error);
        if (mapped) return mapped;
        deps.logger.error("request.failed", {
          requestId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        return problemOf(requestId, "INTERNAL_ERROR");
      })
      .onAfterResponse(({ request, responseValue, set, route: matched }) => {
        const context = requestContext(request);
        const status =
          responseValue instanceof Response ? responseValue.status : typeof set.status === "number" ? set.status : 200;
        const route = metricsRoute(matched, request.method, requestPath(request), isAuthPathAllowed);
        const durationSeconds = (performance.now() - (context?.startedAt ?? performance.now())) / 1000;
        deps.metrics.increment("ntauth_http_requests_total", "Completed API requests", {
          method: request.method,
          route,
          status_class: `${Math.floor(status / 100)}xx`,
        });
        deps.metrics.observe("ntauth_http_request_duration_seconds", "API request latency", durationSeconds, {
          method: request.method,
          route,
        });
        deps.logger.info("request.completed", {
          requestId: context?.requestId,
          method: request.method,
          route,
          status,
          durationMs: Math.round(durationSeconds * 1000),
        });
      })
      .use(docs)
      .get("/health", () => ({ status: "ok" as const }))
      .get("/ready", async ({ request }) => {
        const state = await deps.readiness();
        return state.database && state.redis
          ? { status: "ready" as const }
          : problemOf(requestIdOf(request), "NOT_READY", {
              detail: !state.database ? "PostgreSQL unavailable" : "Redis unavailable",
            });
      })
      // Refused by the reverse proxy: internal network only (spec 1.5, SEC-33).
      .get(
        "/metrics",
        () => new Response(deps.metrics.render(), { headers: { "content-type": "text/plain; version=0.0.4" } })
      )
      .all("/api/auth/*", ({ request }) => {
        const path = requestPath(request).slice("/api/auth".length);
        if (!isAuthPathAllowed(request.method, path)) return problemOf(requestIdOf(request), "NOT_FOUND");
        return deps.auth.handler(request);
      })
      .use(createRoutes(deps))
  );
}

// The web app and other clients import this type through the declarations `bun run build` writes.
export type App = ReturnType<typeof createApp>;
