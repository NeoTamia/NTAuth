// Owned by lot L1 (spec 6.3): the rate-limit rules of every route, OAuth and invitations included.
// Other lots report new paths to L1 instead of editing this file.
//
// Every subject is hashed by the limiter before it reaches Redis (SEC-09). Rules never bucket by
// `client_id` (F9: NTScout is one public client shared by all its users). A request that carries
// no usable subject still counts, in a bucket of its own per IP, so a malformed body cannot skip
// a limit. `RATE_LIMIT_<ID>=<limit>/<seconds>` overrides a default (spec 2.5).
import type { RateLimitInput, RateLimitRule } from "./types";

const MINUTE = 60;
const QUARTER_HOUR = 15 * MINUTE;
/**
 * Largest body a subject is read from. Larger bodies on these routes are refused with 413 before
 * the rules run (`maxBodyBytes`, V2-08): a padded body cannot fall back to a per-IP bucket.
 */
export const MAX_INSPECTED_BODY_BYTES = 16 * 1024;
const SESSION_COOKIES = new Set(["__Secure-better-auth.session_token", "better-auth.session_token"]);

/** JSON or form fields of the request, read from a clone so the route still gets the body. */
async function bodyFields(request: Request): Promise<Record<string, unknown>> {
  const length = Number(request.headers.get("content-length") ?? "0");
  if (length > MAX_INSPECTED_BODY_BYTES) return {};
  const type = request.headers.get("content-type") ?? "";
  try {
    const text = await request.clone().text();
    if (text.length > MAX_INSPECTED_BODY_BYTES) return {};
    if (type.includes("application/json")) {
      const value = JSON.parse(text) as unknown;
      return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
    }
    if (type.includes("application/x-www-form-urlencoded")) return Object.fromEntries(new URLSearchParams(text));
  } catch {
    return {};
  }
  return {};
}

function field(fields: Record<string, unknown>, name: string, normalize = false): string | undefined {
  const value = fields[name];
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) return undefined;
  return normalize ? value.trim().toLowerCase() : value;
}

/** Better Auth session cookie value (signed token), the subject of per-session limits. */
export function sessionCookie(request: Request): string | undefined {
  const header = request.headers.get("cookie");
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const name = part.slice(0, separator).trim();
    if (SESSION_COOKIES.has(name)) return part.slice(separator + 1).trim() || undefined;
  }
  return undefined;
}

const byIp = ({ ip }: RateLimitInput) => `ip:${ip}`;

/** Subject from body fields, or the per-IP "none" bucket when the body has none of them. */
function byBodyField(names: readonly string[], options: { normalize?: boolean; withIp?: boolean } = {}) {
  return async ({ request, ip }: RateLimitInput) => {
    const fields = await bodyFields(request);
    for (const name of names) {
      const value = field(fields, name, options.normalize);
      if (value !== undefined) return options.withIp ? `${name}:${value}|ip:${ip}` : `${name}:${value}`;
    }
    return `none|ip:${ip}`;
  };
}

const bySession = ({ request, ip }: RateLimitInput) => {
  const token = sessionCookie(request);
  return token ? `session:${token}` : `none|ip:${ip}`;
};

const rule = (
  id: string,
  methods: readonly string[],
  path: string | RegExp,
  limit: number,
  windowSeconds: number,
  subject: RateLimitRule["subject"],
  options: { lockout?: boolean; maxBodyBytes?: number } = {}
): RateLimitRule => ({ id, methods, path, limit, windowSeconds, subject, ...options });
/** Rules keyed by one account or one credential: crossing them is audited (`rate_limit.locked`). */
const LOCKOUT = { lockout: true } as const;
/** Rules whose subject is a body field. */
const BODY = { maxBodyBytes: MAX_INSPECTED_BODY_BYTES } as const;

const POST = ["POST"] as const;
const SIGN_IN = "/api/auth/sign-in/email";
const MFA_CODE_PATHS = /^\/api\/v1\/mfa\/(?:challenge|enrollment\/verify)$/;
const INVITATION_TOKEN_PATHS = /^\/api\/v1\/invitations\/(?:preview|accept)$/;
const OAUTH_INTERACTION_PATHS =
  /^\/api\/(?:auth\/oauth2\/(?:consent|continue)|v1\/oauth\/(?:authorization-context|organization-selection))$/;

export const RATE_LIMIT_RULES: readonly RateLimitRule[] = Object.freeze([
  // Sign-in (P2). Keyed by email and IP together: an attacker elsewhere cannot lock a victim out,
  // and the lockout rule stops a burst from one place for 15 minutes (SEC-28: the 11th try fails).
  rule("auth_sign_in", POST, SIGN_IN, 10, MINUTE, byBodyField(["email"], { normalize: true, withIp: true }), {
    ...LOCKOUT,
    ...BODY,
  }),
  rule(
    "auth_sign_in_lockout",
    POST,
    SIGN_IN,
    20,
    QUARTER_HOUR,
    byBodyField(["email"], { normalize: true, withIp: true }),
    { ...LOCKOUT, ...BODY }
  ),
  rule("auth_sign_in_ip", POST, SIGN_IN, 60, MINUTE, byIp),

  // Password recovery and change (P4, SEC-25): by email (no inbox flooding), by token hash and by IP.
  rule(
    "password_forgot",
    POST,
    "/api/v1/password/forgot",
    5,
    QUARTER_HOUR,
    byBodyField(["email"], { normalize: true }),
    BODY
  ),
  rule("password_forgot_ip", POST, "/api/v1/password/forgot", 20, QUARTER_HOUR, byIp),
  rule("password_reset", POST, "/api/v1/password/reset", 5, QUARTER_HOUR, byBodyField(["token"]), {
    ...LOCKOUT,
    ...BODY,
  }),
  rule("password_reset_ip", POST, "/api/v1/password/reset", 20, QUARTER_HOUR, byIp),
  rule("password_change", POST, "/api/v1/password/change", 10, QUARTER_HOUR, bySession),

  // MFA (SEC-04): 30 codes per minute per IP on top of the per-user lock after 5 failures, and
  // the password check of an enrollment limited per session.
  rule("mfa_code_ip", POST, MFA_CODE_PATHS, 30, MINUTE, byIp),
  rule("mfa_enrollment", POST, "/api/v1/mfa/enrollment", 10, QUARTER_HOUR, bySession),

  // Invitations (SEC-25, lot L2 routes): by token hash and by IP.
  rule("invitation_preview", POST, "/api/v1/invitations/preview", 20, QUARTER_HOUR, byBodyField(["token"]), BODY),
  rule("invitation_accept", POST, "/api/v1/invitations/accept", 5, QUARTER_HOUR, byBodyField(["token"]), {
    ...LOCKOUT,
    ...BODY,
  }),
  rule("invitation_ip", POST, INVITATION_TOKEN_PATHS, 30, 5 * MINUTE, byIp),

  // OAuth (SEC-09, lot L4 routes). authorize: per IP only. token: per presented code or refresh
  // token (10/min), plus a high per-IP ceiling for NATs and the NTScout BFF.
  rule("oauth_authorize_ip", ["GET", "HEAD"], "/api/auth/oauth2/authorize", 60, MINUTE, byIp),
  rule("oauth_token", POST, "/api/auth/oauth2/token", 10, MINUTE, byBodyField(["refresh_token", "code"]), {
    ...LOCKOUT,
    ...BODY,
  }),
  rule("oauth_token_ip", POST, "/api/auth/oauth2/token", 600, MINUTE, byIp),
  rule("oauth_interaction_ip", POST, OAUTH_INTERACTION_PATHS, 120, MINUTE, byIp),
  rule("oauth_revoke_ip", POST, "/api/auth/oauth2/revoke", 600, MINUTE, byIp),
  rule("oauth_userinfo_ip", ["GET", "POST"], "/api/auth/oauth2/userinfo", 600, MINUTE, byIp),
  rule("oauth_end_session_ip", ["GET", "POST"], "/api/auth/oauth2/end-session", 60, MINUTE, byIp),
]);
