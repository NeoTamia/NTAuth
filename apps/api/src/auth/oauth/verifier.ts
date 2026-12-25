// The real AccessTokenVerifier (spec 6.3, SEC-01, SEC-14): signature against the signing keys kept
// in memory (reloaded on an unknown `kid`, never per request), issuer fixed to AUTH_BASE_URL, exact
// claim set, then one SQL query for the session, the user and the `jti` revocation.
import { AccessTokenClaimsSchema, type AccessTokenClaims } from "@neotamia/ntauth-contracts";
import { DomainError, type Database } from "@neotamia/ntauth-database";
import { audienceForService } from "@neotamia/permissions";
import { sql } from "drizzle-orm";
import { errors, importJWK, jwtVerify, type CryptoKey, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { Value } from "typebox/value";
import type { AccessTokenVerifier, VerifiedAccessToken } from "../access-token";
import type { Clock } from "../../http/request-context";
import { isSigningKeyPublished, readSigningKeys } from "./better-auth-internals";
import { SIGNING_KEYS } from "./config";
import { signingKeysGeneration } from "./signing-key-events";

/** A burst of random `kid` values reloads the keys at most once per interval. */
const MIN_RELOAD_INTERVAL_MS = 1000;

export interface NTAuthAccessTokenVerifier extends AccessTokenVerifier {
  /**
   * Verifies signature, issuer, type and expiry only (userinfo, revocation and logout checks).
   * `audience`, when given, must be one of the `aud` values.
   */
  verifySignature(token: string, options?: { audience?: string; typ?: string }): Promise<JWTPayload>;
  /** Session alive, user active and `jti` not revoked, in one query. */
  isActive(claims: { sid: string; sub: string; jti: string }): Promise<boolean>;
  /** Drops the cached keys (after a rotation); the next verification reloads them. */
  invalidate(): void;
}

interface CachedKey {
  key: CryptoKey;
  expiresAt: Date | null;
}

export function createNTAuthAccessTokenVerifier(options: {
  db: Database;
  issuer: string;
  clock: Clock;
}): NTAuthAccessTokenVerifier {
  const { db, issuer, clock } = options;
  let keys = new Map<string, CachedKey>();
  let loadedAt = 0;
  let loadedGeneration = -1;
  let loading: Promise<void> | undefined;

  async function reload(): Promise<void> {
    const generation = signingKeysGeneration();
    const rows = await readSigningKeys(db);
    const next = new Map<string, CachedKey>();
    for (const row of rows) {
      if (row.alg !== SIGNING_KEYS.alg) continue;
      // oxlint-disable-next-line eslint/no-await-in-loop -- a handful of keys, imported once per reload.
      const key = (await importJWK({ ...row.publicJwk, alg: row.alg }, row.alg)) as CryptoKey;
      next.set(row.kid, { key, expiresAt: row.expiresAt });
    }
    keys = next;
    loadedAt = Date.now();
    loadedGeneration = generation;
  }

  async function ensureLoaded(force: boolean): Promise<void> {
    const stale = loadedGeneration !== signingKeysGeneration();
    if (!force && !stale) return;
    if (force && !stale && Date.now() - loadedAt < MIN_RELOAD_INTERVAL_MS) return;
    loading ??= reload().finally(() => {
      loading = undefined;
    });
    await loading;
  }

  const getKey: JWTVerifyGetKey = async header => {
    if (header.alg !== SIGNING_KEYS.alg || typeof header.kid !== "string") throw new errors.JWKSNoMatchingKey();
    await ensureLoaded(false);
    let entry = keys.get(header.kid);
    if (!entry) {
      await ensureLoaded(true);
      entry = keys.get(header.kid);
    }
    if (!entry || !isSigningKeyPublished(entry, clock.now())) throw new errors.JWKSNoMatchingKey();
    return entry.key;
  };

  async function verifySignature(token: string, verifyOptions: { audience?: string; typ?: string } = {}) {
    const { payload } = await jwtVerify(token, getKey, {
      issuer,
      algorithms: [SIGNING_KEYS.alg],
      currentDate: clock.now(),
      ...(verifyOptions.audience ? { audience: verifyOptions.audience } : {}),
      ...(verifyOptions.typ ? { typ: verifyOptions.typ } : {}),
    });
    return payload;
  }

  async function isActive(claims: { sid: string; sub: string; jti: string }): Promise<boolean> {
    const now = clock.now();
    const rows = await db.execute<{ active: boolean; revoked: boolean }>(sql`
      select
        exists(
          select 1 from "session" s join "user" u on u.id = s.user_id
          where s.id = ${claims.sid} and s.user_id = ${claims.sub} and s.expires_at > ${now} and u.status = 'active'
        ) as active,
        exists(
          select 1 from oauth_token_revocations r where r.jti = ${claims.jti} and r.expires_at > ${now}
        ) as revoked
    `);
    const row = rows[0];
    return row?.active === true && row.revoked === false;
  }

  async function verify(token: string): Promise<VerifiedAccessToken> {
    let payload: JWTPayload;
    try {
      payload = await verifySignature(token, { typ: "at+jwt" });
    } catch {
      throw new DomainError("INVALID_TOKEN");
    }
    if (!Value.Check(AccessTokenClaimsSchema, payload)) throw new DomainError("INVALID_TOKEN");
    const claims = payload as AccessTokenClaims;
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const audience = audienceForService(claims.service);
    if (!audience || !audiences.includes(audience)) throw new DomainError("INVALID_TOKEN");
    if (!(await isActive(claims))) throw new DomainError("INVALID_TOKEN");
    return { claims };
  }

  return {
    verify,
    verifySignature,
    isActive,
    invalidate() {
      loadedGeneration = -1;
    },
  };
}
