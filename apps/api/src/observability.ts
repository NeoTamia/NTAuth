import { createStructuredLogger, MetricsRegistry } from "@neotamia/observability";

const SAFE_REQUEST_ID = /^[a-zA-Z0-9._:-]{1,128}$/;

/** Returns a safe request ID: validates the client-supplied header against the
 *  schema constraint (varchar(128)) and falls back to a generated UUID.
 *  Prevents audit-row suppression via oversized x-request-id headers. */
export function safeRequestId(supplied: string | null | undefined): string {
  return supplied && SAFE_REQUEST_ID.test(supplied) ? supplied : crypto.randomUUID();
}

// Explicit route templates — anything not matching a known pattern maps to :unknown
// to bound metric cardinality. Better Auth endpoints are enumerated; v1 API routes
// use :id for UUID path parameters.
const ROUTE_TEMPLATES: Array<{ label: string; pattern: RegExp }> = [
  // Better Auth / OAuth endpoints
  { pattern: /^\/api\/auth\/sign-in(\/|$)/, label: "/api/auth/sign-in" },
  { pattern: /^\/api\/auth\/sign-up(\/|$)/, label: "/api/auth/sign-up" },
  { pattern: /^\/api\/auth\/sign-out(\/|$)/, label: "/api/auth/sign-out" },
  { pattern: /^\/api\/auth\/session(\/|$)/, label: "/api/auth/session" },
  { pattern: /^\/api\/auth\/token(\/|$)/, label: "/api/auth/token" },
  { pattern: /^\/api\/auth\/jwks(\/|$)/, label: "/api/auth/jwks" },
  { pattern: /^\/api\/auth\/\.well-known(\/|$)/, label: "/api/auth/.well-known" },
  { pattern: /^\/api\/auth\/callback(\/|$)/, label: "/api/auth/callback" },
  { pattern: /^\/api\/auth\/forget-password(\/|$)/, label: "/api/auth/forget-password" },
  { pattern: /^\/api\/auth\/reset-password(\/|$)/, label: "/api/auth/reset-password" },
  { pattern: /^\/api\/auth\/verify-email(\/|$)/, label: "/api/auth/verify-email" },
  { pattern: /^\/api\/auth\/change-password(\/|$)/, label: "/api/auth/change-password" },
  { pattern: /^\/api\/auth\/change-email(\/|$)/, label: "/api/auth/change-email" },
  { pattern: /^\/api\/auth\/revoke(\/|$)/, label: "/api/auth/revoke" },
  { pattern: /^\/api\/auth\/end-session(\/|$)/, label: "/api/auth/end-session" },
  { pattern: /^\/api\/auth\/authorize(\/|$)/, label: "/api/auth/authorize" },
  { pattern: /^\/api\/auth\/consent(\/|$)/, label: "/api/auth/consent" },
  { pattern: /^\/api\/auth\/continue(\/|$)/, label: "/api/auth/continue" },
  { pattern: /^\/api\/auth\/userinfo(\/|$)/, label: "/api/auth/userinfo" },
  { pattern: /^\/api\/auth\/introspect(\/|$)/, label: "/api/auth/introspect" },
  { pattern: /^\/api\/auth\/error(\/|$)/, label: "/api/auth/error" },
  { pattern: /^\/api\/auth\/ok(\/|$)/, label: "/api/auth/ok" },
  // v1 API — resource routes
  { pattern: /^\/api\/v1\/password\/(forgot|reset|change)$/, label: "/api/v1/password/:action" },
  { pattern: /^\/api\/v1\/invitations\/validate$/, label: "/api/v1/invitations/validate" },
  { pattern: /^\/api\/v1\/invitations\/accept$/, label: "/api/v1/invitations/accept" },
  { pattern: /^\/api\/v1\/invitations\/?$/, label: "/api/v1/invitations" },
  { pattern: /^\/api\/v1\/invitations\/[0-9a-f-]{36}$/i, label: "/api/v1/invitations/:id" },
  { pattern: /^\/api\/v1\/mfa\/(status|enroll|verify)$/, label: "/api/v1/mfa/:action" },
  {
    pattern: /^\/api\/v1\/oauth\/signing-keys\/rotate$/,
    label: "/api/v1/oauth/signing-keys/rotate",
  },
  { pattern: /^\/api\/v1\/organizations\/?$/, label: "/api/v1/organizations" },
  { pattern: /^\/api\/v1\/organizations\/[0-9a-f-]{36}$/i, label: "/api/v1/organizations/:id" },
  {
    pattern: /^\/api\/v1\/organizations\/[0-9a-f-]{36}\/members\/[0-9a-f-]{36}$/i,
    label: "/api/v1/organizations/:id/members/:userId",
  },
  { pattern: /^\/api\/v1\/users\/?$/, label: "/api/v1/users" },
  { pattern: /^\/api\/v1\/users\/[0-9a-f-]{36}$/i, label: "/api/v1/users/:id" },
  {
    pattern: /^\/api\/v1\/users\/[0-9a-f-]{36}\/sessions\/revoke$/,
    label: "/api/v1/users/:id/sessions/revoke",
  },
  { pattern: /^\/api\/v1\/users\/[0-9a-f-]{36}\/status$/, label: "/api/v1/users/:id/status" },
  {
    pattern: /^\/api\/v1\/service-grants\/administration$/,
    label: "/api/v1/service-grants/administration",
  },
  { pattern: /^\/api\/v1\/service-grants\/?$/, label: "/api/v1/service-grants" },
  { pattern: /^\/api\/v1\/service-grants\/[0-9a-f-]{36}$/i, label: "/api/v1/service-grants/:id" },
  { pattern: /^\/api\/v1\/iam\/groups\/?$/, label: "/api/v1/iam/groups" },
  {
    pattern: /^\/api\/v1\/iam\/groups\/[0-9a-f-]{36}\/members\/[0-9a-f-]{36}$/i,
    label: "/api/v1/iam/groups/:id/members/:userId",
  },
  {
    pattern: /^\/api\/v1\/iam\/policies\/[0-9a-f-]{36}\/attachments\/?$/i,
    label: "/api/v1/iam/policies/:id/attachments",
  },
  {
    pattern: /^\/api\/v1\/iam\/attachments\/[0-9a-f-]{36}$/i,
    label: "/api/v1/iam/attachments/:id",
  },
  { pattern: /^\/api\/v1\/audit-events\/scopes$/, label: "/api/v1/audit-events/scopes" },
  { pattern: /^\/api\/v1\/audit-events\/export$/, label: "/api/v1/audit-events/export" },
  { pattern: /^\/api\/v1\/audit-events\/?$/, label: "/api/v1/audit-events" },
  {
    pattern: /^\/api\/v1\/email-verification\/(request|verify)$/,
    label: "/api/v1/email-verification/:action",
  },
  // Infrastructure
  { pattern: /^\/health$/, label: "/health" },
  { pattern: /^\/ready$/, label: "/ready" },
  { pattern: /^\/metrics$/, label: "/metrics" },
];

function routeLabel(request: Request) {
  const pathname = new URL(request.url).pathname;
  for (const { pattern, label } of ROUTE_TEMPLATES) {
    if (pattern.test(pathname)) return label;
  }
  return ":unknown";
}

export function createApiObservability(options: {
  logger?: ReturnType<typeof createStructuredLogger>;
  metrics?: MetricsRegistry;
  now?: () => number;
}) {
  const logger = options.logger ?? createStructuredLogger("api");
  const metrics = options.metrics ?? new MetricsRegistry();
  const started = new WeakMap<Request, { requestId: string; time: number }>();
  const now = options.now ?? performance.now.bind(performance);

  return {
    begin(request: Request) {
      const requestId = safeRequestId(request.headers.get("x-request-id"));
      started.set(request, { requestId, time: now() });
      return requestId;
    },
    dependencyUnavailable(dependency: "postgres" | "redis") {
      metrics.increment("ntauth_readiness_failures_total", "Failed dependency readiness checks", {
        dependency,
      });
    },
    event(
      level: "debug" | "error" | "info" | "warn",
      event: string,
      fields: Readonly<Record<string, unknown>> = {},
    ) {
      logger.log(level, event, fields);
    },
    finish(request: Request, status: number) {
      const context = started.get(request);
      if (!context) return;
      started.delete(request);
      const durationSeconds = Math.max(0, now() - context.time) / 1_000;
      const route = routeLabel(request);
      const labels = {
        method: request.method,
        route,
        status_class: `${Math.floor(status / 100)}xx`,
      };
      metrics.increment("ntauth_http_requests_total", "Completed API requests", labels);
      metrics.observe(
        "ntauth_http_request_duration_seconds",
        "API request latency in seconds",
        durationSeconds,
        { method: request.method, route },
      );
      if (route.startsWith("/api/auth") && status >= 400) {
        metrics.increment("ntauth_auth_failures_total", "Failed authentication requests", {
          route,
          status: String(status),
        });
      }
      if (status === 429 || (status === 503 && route.startsWith("/api/auth"))) {
        metrics.increment(
          "ntauth_rate_limit_rejections_total",
          "Requests rejected by authentication protection",
          { reason: status === 429 ? "quota_or_lock" : "store_unavailable", route },
        );
      }
      logger.log(status >= 500 ? "error" : status >= 400 ? "warn" : "info", "request_completed", {
        duration_ms: Math.round(durationSeconds * 1_000),
        method: request.method,
        request_id: context.requestId,
        route,
        status,
      });
    },
    renderMetrics() {
      return metrics.render();
    },
  };
}

export type ApiObservability = ReturnType<typeof createApiObservability>;
