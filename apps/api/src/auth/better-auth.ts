// Better Auth core (S6): email and password only, sessions in PostgreSQL, no sign-up, no IP. Lot L4
// injects the OAuth plugins (`jwt`, `oauthProvider`) through `extension`; this file stays frozen.
import { drizzleAdapter } from "@better-auth/drizzle-adapter/relations-v2";
import { recordAudit, schema, type Database } from "@neotamia/ntauth-database";
import { APIError, betterAuth, type BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware } from "better-auth/api";
import { symmetricDecrypt } from "better-auth/crypto";
import { sql } from "drizzle-orm";
import type { BetterAuthSecret } from "../env";
import { requestIdOf } from "../http/request-context";
import type { AuthPathRule } from "./paths";
import { minimizeUserAgent } from "./user-agent";

export interface AuthExtension {
  /** Better Auth plugins appended after the core configuration. */
  plugins: BetterAuthPlugin[];
  /** Extra /api/auth paths to expose (SEC-17 whitelist). */
  authPaths: readonly AuthPathRule[];
}

export interface CreateAuthOptions {
  db: Database;
  /** Issuer, exactly `<origin>/api/auth` (SEC-01). */
  authBaseUrl: string;
  secrets: readonly BetterAuthSecret[];
  trustedOrigins: readonly string[];
  production: boolean;
  extension?: AuthExtension;
}

export const SESSION_EXPIRES_IN_SECONDS = 7 * 24 * 60 * 60;
export const SESSION_UPDATE_AGE_SECONDS = 24 * 60 * 60;
// Same message and status as a wrong password: a disabled account is not revealed (P2, 5.2).
/** Byte for byte Better Auth's answer, key order included (V2-05): the body must not tell the cases apart. */
const INVALID_CREDENTIALS = { message: "Invalid email or password", code: "INVALID_EMAIL_OR_PASSWORD" };

async function accountOf(db: Database, email: string): Promise<{ id: string; allowed: boolean } | undefined> {
  const rows = await db.execute<{ id: string; allowed: boolean }>(
    sql`select id, (status = 'active' and email_verified) as allowed from "user" where email = ${email.trim().toLowerCase()}`
  );
  return rows[0];
}

type SignInOutcome =
  | { outcome: "success"; userId: string; sessionId: string }
  | { outcome: "denied"; reason: "invalid_credentials" | "account_inactive"; userId: string | null };

/**
 * `auth.sign_in` audit (SEC-27). Better Auth owns the sign-in transaction, so the event is written
 * right after it; a failed write is never turned into a sign-in failure. A refused attempt names the
 * targeted account by ID when it exists, never by email, and never carries the password.
 */
async function auditSignIn(db: Database, request: Request | undefined, event: SignInOutcome): Promise<void> {
  try {
    await recordAudit(db, {
      action: "auth.sign_in",
      outcome: event.outcome,
      actor: event.outcome === "success" ? { type: "user", userId: event.userId } : { type: "system" },
      requestId: request ? requestIdOf(request) : crypto.randomUUID(),
      resourceType: event.outcome === "success" ? "session" : "user",
      resourceId: event.outcome === "success" ? event.sessionId : event.userId,
      metadata: event.outcome === "denied" ? { reason: event.reason } : {},
    });
  } catch {
    // The request log still records the sign-in; an audit outage must not lock everyone out.
  }
}

/** Better Auth endpoints that end sessions (SEC-27, NTAUTH-129), with the event each one writes. */
const SESSION_ENDINGS = {
  "/sign-out": "auth.sign_out",
  "/revoke-session": "session.revoked",
  "/revoke-sessions": "sessions.revoked",
  "/revoke-other-sessions": "sessions.revoked",
} as const;
type SessionEndingPath = keyof typeof SESSION_ENDINGS;

interface PendingSessionEnd {
  path: SessionEndingPath;
  userId: string;
  sessionId: string;
  /** Live sessions the request may end; the after hook counts those that are gone. */
  candidates: string[];
}

function isSessionEndingPath(path: string): path is SessionEndingPath {
  return Object.hasOwn(SESSION_ENDINGS, path);
}

/**
 * What a session-ending request can end, read before Better Auth runs it. Nothing when the request
 * carries no live session (no actor: Better Auth answers 401 or ends nothing) or, for
 * `/revoke-session`, names no live session of the same user: like a 404 of the guards, an unknown or
 * foreign token is not recorded.
 */
async function pendingSessionEnd(
  db: Database,
  path: SessionEndingPath,
  token: string,
  body: unknown
): Promise<PendingSessionEnd | undefined> {
  const now = new Date();
  const current = (
    await db.execute<{ id: string; user_id: string }>(
      sql`select id, user_id from "session" where token = ${token} and expires_at > ${now}`
    )
  )[0];
  if (!current) return undefined;
  const base = { path, userId: current.user_id, sessionId: current.id };
  if (path === "/sign-out") return { ...base, candidates: [current.id] };
  if (path === "/revoke-session") {
    const target = (body as { token?: unknown } | undefined)?.token;
    if (typeof target !== "string") return undefined;
    const rows = await db.execute<{ id: string }>(
      sql`select id from "session" where token = ${target} and user_id = ${current.user_id} and expires_at > ${now}`
    );
    return rows[0] ? { ...base, candidates: [rows[0].id] } : undefined;
  }
  const others = path === "/revoke-other-sessions" ? sql`and id <> ${current.id}` : sql``;
  const rows = await db.execute<{ id: string }>(
    sql`select id from "session" where user_id = ${current.user_id} and expires_at > ${now} ${others}`
  );
  return { ...base, candidates: rows.map(row => row.id) };
}

/**
 * Writes the event of a session-ending request that Better Auth answered without an error, from
 * the sessions actually gone: exactly one event per request, never a session token. As for
 * `auth.sign_in`, Better Auth owns the deletion, so an audit outage never fails the request.
 */
async function auditSessionEnd(db: Database, request: Request, pending: PendingSessionEnd): Promise<void> {
  try {
    const remaining = new Set(
      pending.candidates.length === 0
        ? []
        : (
            await db.execute<{ id: string }>(
              sql`select id from "session" where id in (${sql.join(
                pending.candidates.map(id => sql`${id}`),
                sql`, `
              )})`
            )
          ).map(row => row.id)
    );
    const ended = pending.candidates.filter(id => !remaining.has(id));
    const base = {
      outcome: "success" as const,
      actor: { type: "user" as const, userId: pending.userId },
      requestId: requestIdOf(request),
    };
    if (pending.path === "/revoke-sessions" || pending.path === "/revoke-other-sessions") {
      await recordAudit(db, {
        ...base,
        action: "sessions.revoked",
        resourceType: "user",
        resourceId: pending.userId,
        metadata: { count: ended.length, scope: pending.path === "/revoke-sessions" ? "all" : "others" },
      });
      return;
    }
    const [sessionId] = ended;
    if (sessionId === undefined) return;
    if (pending.path === "/sign-out") {
      await recordAudit(db, { ...base, action: "auth.sign_out", resourceType: "session", resourceId: sessionId });
    } else {
      await recordAudit(db, {
        ...base,
        action: "session.revoked",
        resourceType: "session",
        resourceId: sessionId,
        metadata: { sessionId },
      });
    }
  } catch {
    // The request log still records the call; an audit outage must not keep a session alive.
  }
}

/** An APIError of any copy of better-call (an `instanceof` check would depend on module identity). */
function isRefusal(value: unknown): boolean {
  return value instanceof Error && typeof (value as { statusCode?: unknown }).statusCode === "number";
}

function emailOf(body: unknown): string | undefined {
  const email = (body as { email?: unknown } | undefined)?.email;
  return typeof email === "string" ? email : undefined;
}

export function createAuth(options: CreateAuthOptions) {
  const issuer = new URL(options.authBaseUrl);
  const { db } = options;
  // Read in the before hook, used in the after hook of the same request.
  const pendingEnds = new WeakMap<Request, PendingSessionEnd>();
  return betterAuth({
    appName: "NTAuth",
    baseURL: issuer.origin,
    basePath: "/api/auth",
    secrets: options.secrets.map(secret => ({ version: secret.version, value: secret.value })),
    database: drizzleAdapter(db, { provider: "pg", schema }),
    trustedOrigins: [...options.trustedOrigins],
    telemetry: { enabled: false },
    // NTAuth applies its own Redis-backed limits (security/rate-limit, SEC-09).
    rateLimit: { enabled: false },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      autoSignIn: false,
      minPasswordLength: 12,
      maxPasswordLength: 128,
      revokeSessionsOnPasswordReset: true,
    },
    user: {
      changeEmail: { enabled: false },
      deleteUser: { enabled: false },
      additionalFields: {
        status: { type: "string", required: false, defaultValue: "active", input: false },
        statusChangedAt: { type: "date", required: false, input: false },
        deletedAt: { type: "date", required: false, input: false },
      },
    },
    session: {
      expiresIn: SESSION_EXPIRES_IN_SECONDS,
      updateAge: SESSION_UPDATE_AGE_SECONDS,
      // Revocations apply on the next request (SEC-23): no signed cookie cache, no secondary storage.
      cookieCache: { enabled: false },
      additionalFields: { mfaVerifiedUntil: { type: "date", required: false, input: false } },
    },
    account: { accountLinking: { enabled: false } },
    advanced: {
      useSecureCookies: options.production,
      ipAddress: { disableIpTracking: true },
      defaultCookieAttributes: { httpOnly: true, sameSite: "lax", secure: options.production },
    },
    hooks: {
      before: createAuthMiddleware(async context => {
        if (isSessionEndingPath(context.path)) {
          if (!context.request) return;
          const token = await context.getSignedCookie(
            context.context.authCookies.sessionToken.name,
            context.context.secret
          );
          if (!token) return;
          const pending = await pendingSessionEnd(db, context.path, token, context.body).catch(() => undefined);
          if (pending) pendingEnds.set(context.request, pending);
          return;
        }
        if (context.path !== "/sign-in/email") return;
        const email = emailOf(context.body);
        // Unknown emails fall through to Better Auth, which answers the same error.
        const account = email === undefined ? undefined : await accountOf(db, email);
        if (account && !account.allowed) {
          // Same work as Better Auth for an unknown email or a wrong password (V2-05): without it the
          // answer time tells suspended, deactivated and unverified accounts apart.
          const password = (context.body as { password?: unknown } | undefined)?.password;
          await context.context.password.hash(typeof password === "string" ? password : "");
          await auditSignIn(db, context.request, { outcome: "denied", reason: "account_inactive", userId: account.id });
          throw new APIError("UNAUTHORIZED", INVALID_CREDENTIALS);
        }
      }),
      after: createAuthMiddleware(async context => {
        if (isSessionEndingPath(context.path)) {
          const pending = context.request ? pendingEnds.get(context.request) : undefined;
          if (context.request && pending && !isRefusal(context.context.returned)) {
            await auditSessionEnd(db, context.request, pending);
          }
          return;
        }
        if (context.path !== "/sign-in/email") return;
        const created = context.context.newSession;
        if (created) {
          await auditSignIn(db, context.request, {
            outcome: "success",
            userId: created.user.id,
            sessionId: created.session.id,
          });
        } else if (isRefusal(context.context.returned)) {
          const email = emailOf(context.body);
          const account = email === undefined ? undefined : await accountOf(db, email);
          await auditSignIn(db, context.request, {
            outcome: "denied",
            reason: "invalid_credentials",
            userId: account?.id ?? null,
          });
        }
      }),
    },
    databaseHooks: {
      session: {
        create: {
          // Defense in depth (SEC-17, SEC-24): no session for an inactive or unverified user, whatever
          // the path that creates it; IP never stored, user agent reduced to the browser family.
          before: async session => {
            const rows = await db.execute<{ allowed: boolean }>(
              sql`select (status = 'active' and email_verified) as allowed from "user" where id = ${session.userId}`
            );
            if (!rows[0]?.allowed) return false;
            return { data: { ...session, ipAddress: null, userAgent: minimizeUserAgent(session.userAgent) } };
          },
        },
        update: {
          before: async session => ({
            data: {
              ...session,
              ...("ipAddress" in session ? { ipAddress: null } : {}),
              ...(typeof session.userAgent === "string" ? { userAgent: minimizeUserAgent(session.userAgent) } : {}),
            },
          }),
        },
      },
    },
    plugins: [...(options.extension?.plugins ?? [])],
  });
}

export type Auth = ReturnType<typeof createAuth>;

/**
 * SEC-15 startup probe: every stored signing key must decrypt with one of BETTER_AUTH_SECRETS.
 * Retiring a secret version while a key still needs it would turn token and refresh into 500s.
 */
export async function assertSigningKeysDecryptable(auth: Auth, db: Database): Promise<void> {
  const context = await auth.$context;
  const rows = await db.execute<{ id: string; private_key: string }>(sql`select id, private_key from jwks`);
  for (const row of rows) {
    let envelope: unknown;
    try {
      envelope = JSON.parse(row.private_key);
    } catch {
      envelope = row.private_key;
    }
    try {
      // oxlint-disable-next-line eslint/no-await-in-loop -- a handful of keys, checked once at startup.
      await symmetricDecrypt({ key: context.secretConfig, data: String(envelope) });
    } catch {
      throw new Error(`Signing key ${row.id} cannot be decrypted with BETTER_AUTH_SECRETS; keep its secret version`);
    }
  }
}
