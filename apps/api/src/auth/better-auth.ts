// Better Auth core (S6): email and password only, sessions in PostgreSQL, no sign-up, no IP. Lot L4
// injects the OAuth plugins (`jwt`, `oauthProvider`) through `extension`; this file stays frozen.
import { drizzleAdapter } from "@better-auth/drizzle-adapter/relations-v2";
import { schema, type Database } from "@neotamia/ntauth-database";
import { APIError, betterAuth, type BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware } from "better-auth/api";
import { symmetricDecrypt } from "better-auth/crypto";
import { sql } from "drizzle-orm";
import type { BetterAuthSecret } from "../env";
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
const INVALID_CREDENTIALS = { code: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid email or password" };

async function signInAllowed(db: Database, email: string): Promise<boolean> {
  const rows = await db.execute<{ allowed: boolean }>(
    sql`select (status = 'active' and email_verified) as allowed from "user" where email = ${email.trim().toLowerCase()}`
  );
  // Unknown emails fall through to Better Auth, which answers the same error.
  return rows[0]?.allowed ?? true;
}

export function createAuth(options: CreateAuthOptions) {
  const issuer = new URL(options.authBaseUrl);
  const { db } = options;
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
        if (context.path !== "/sign-in/email") return;
        const email = (context.body as { email?: unknown } | undefined)?.email;
        if (typeof email === "string" && !(await signInAllowed(db, email))) {
          throw new APIError("UNAUTHORIZED", INVALID_CREDENTIALS);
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
