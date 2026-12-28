import type { DatabaseConnection } from "./client";

const PERIOD_SECONDS = 30;
export const MFA_ELEVATION_SECONDS = 10 * 60;
const MFA_MAX_FAILED_ATTEMPTS = 8;
const MFA_LOCKOUT_SECONDS = 15 * 60;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export class MfaEnrollmentRequiredError extends Error {
  constructor() {
    super("TOTP enrollment is required");
    this.name = "MfaEnrollmentRequiredError";
  }
}

export class InvalidMfaChallengeError extends Error {
  constructor() {
    super("TOTP challenge is invalid, expired, or already used");
    this.name = "InvalidMfaChallengeError";
  }
}

export class MfaLockedError extends Error {
  readonly lockedUntil: Date | undefined;
  constructor(lockedUntil?: Date) {
    super("TOTP challenge is temporarily locked due to too many failed attempts");
    this.name = "MfaLockedError";
    this.lockedUntil = lockedUntil;
  }
}

function base32Encode(bytes: Uint8Array) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(value: string) {
  let bits = 0;
  let buffer = 0;
  const output: number[] = [];
  for (const character of value.replaceAll("=", "").toUpperCase()) {
    const index = BASE32.indexOf(character);
    if (index < 0) throw new InvalidMfaChallengeError();
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

function counterBytes(counter: number) {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(counter), false);
  return bytes;
}

export function generateTotpSecret() {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

export function totpCounter(now = new Date()) {
  return Math.floor(now.getTime() / 1_000 / PERIOD_SECONDS);
}

export async function generateTotpCode(secret: string, counter: number) {
  const key = await crypto.subtle.importKey(
    "raw",
    base32Decode(secret),
    { hash: "SHA-1", name: "HMAC" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes(counter)));
  const offset = digest[digest.length - 1]! & 15;
  const binary =
    ((digest[offset]! & 127) << 24) |
    (digest[offset + 1]! << 16) |
    (digest[offset + 2]! << 8) |
    digest[offset + 3]!;
  return String(binary % 1_000_000).padStart(6, "0");
}

/** H-01: derive a domain-separated sub-key via HKDF before using it as an
 *  encryption key. Prevents cross-protocol key reuse with the master secret. */
async function deriveTotpSubKey(masterSecret: string): Promise<string> {
  const masterKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(masterSecret),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new TextEncoder().encode("ntauth-v1"),
      info: new TextEncoder().encode("totp-encryption"),
    },
    masterKey,
    256,
  );
  return Buffer.from(bits).toString("hex");
}

async function encryptionKey(secret: string, version: "v1" | "v2" = "v2") {
  // v1: raw SHA-256(secret) — legacy, kept for decrypting existing secrets.
  // v2: SHA-256(HKDF(secret, "totp-encryption")) — domain-separated (H-01).
  const keyMaterial = version === "v2" ? await deriveTotpSubKey(secret) : secret;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(keyMaterial));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function encryptTotpSecret(secret: string, applicationSecret: string) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { iv: nonce, name: "AES-GCM" },
    await encryptionKey(applicationSecret, "v2"),
    new TextEncoder().encode(secret),
  );
  return `v2:${Buffer.from(nonce).toString("base64url")}:${Buffer.from(encrypted).toString("base64url")}`;
}

async function decryptTotpSecret(value: string, applicationSecret: string) {
  const [version, nonce, ciphertext] = value.split(":");
  if ((version !== "v1" && version !== "v2") || !nonce || !ciphertext)
    throw new InvalidMfaChallengeError();
  try {
    const decrypted = await crypto.subtle.decrypt(
      { iv: Buffer.from(nonce, "base64url"), name: "AES-GCM" },
      await encryptionKey(applicationSecret, version),
      Buffer.from(ciphertext, "base64url"),
    );
    return new TextDecoder().decode(decrypted);
  } catch {
    throw new InvalidMfaChallengeError();
  }
}

async function matchingCounter(secret: string, code: string, now: Date) {
  if (!/^\d{6}$/.test(code)) return undefined;
  const current = totpCounter(now);
  const counters = [current, current - 1];
  const codes = await Promise.all(counters.map((counter) => generateTotpCode(secret, counter)));
  const index = codes.indexOf(code);
  return index < 0 ? undefined : counters[index];
}

type MfaEnrollmentResult =
  | { kind: "success"; totpURI: string }
  | { kind: "not_platform_admin" }
  | { kind: "current_code_required" }
  | { kind: "invalid_current_code" }
  | { kind: "locked"; lockedUntil?: Date };

export async function beginMfaEnrollment(
  connection: DatabaseConnection,
  input: {
    applicationSecret: string;
    currentCode?: string;
    issuer: string;
    requestId: string;
    userId: string;
  },
  now = new Date(),
): Promise<MfaEnrollmentResult> {
  const secret = generateTotpSecret();
  const encrypted = await encryptTotpSecret(secret, input.applicationSecret);
  return connection.client.begin(async (transaction): Promise<MfaEnrollmentResult> => {
    const [identity] = await transaction<{ email: string }[]>`
      select u.email from "user" u join platform_role_assignments p on p.user_id = u.id
      where u.id = ${input.userId} and u.status = 'active' and p.role = 'platform_admin'
      for update of u
    `;
    if (!identity) {
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.enrollment.start', 'user', ${input.userId}, 'denied', ${input.requestId}, '{}'::jsonb)
      `;
      return { kind: "not_platform_admin" };
    }

    // If a verified enrollment exists, require the current TOTP code to replace it
    const [existing] = await transaction<
      {
        encryptedSecret: string;
        failedAttempts: number;
        lastUsedCounter: number | null;
        lockedUntil: Date | string | null;
        verifiedAt: Date | null;
      }[]
    >`
      select encrypted_secret as "encryptedSecret",
             failed_attempts as "failedAttempts",
             last_used_counter as "lastUsedCounter",
             locked_until as "lockedUntil",
             verified_at as "verifiedAt"
      from mfa_enrollments where user_id = ${input.userId} for update
    `;
    if (existing?.verifiedAt) {
      // Check lockout before processing (F-02)
      const lockedUntil = existing.lockedUntil ? new Date(existing.lockedUntil) : undefined;
      if (lockedUntil && lockedUntil > now) {
        await transaction`
          insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
          values (${input.userId}, 'mfa.enrollment.replace', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: "locked" })}::jsonb)
        `;
        return { kind: "locked", lockedUntil };
      }
      if (!input.currentCode) {
        await transaction`
          insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
          values (${input.userId}, 'mfa.enrollment.replace', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: "current_code_required" })}::jsonb)
        `;
        return { kind: "current_code_required" };
      }
      const currentCounter = await matchingCounter(
        await decryptTotpSecret(existing.encryptedSecret, input.applicationSecret),
        input.currentCode,
        now,
      );
      // Reject replayed codes: the counter must be strictly greater than the last used one
      if (currentCounter === undefined || (existing.lastUsedCounter ?? -1) >= currentCounter) {
        // Count failed attempt toward lockout (F-02)
        const newFailedAttempts = existing.failedAttempts + 1;
        const shouldLock = newFailedAttempts >= MFA_MAX_FAILED_ATTEMPTS;
        const lockUntil = shouldLock ? new Date(now.getTime() + MFA_LOCKOUT_SECONDS * 1_000) : null;
        await transaction`
          update mfa_enrollments
          set failed_attempts = ${shouldLock ? 0 : newFailedAttempts},
              locked_until = ${lockUntil ? lockUntil.toISOString() : null},
              updated_at = ${now.toISOString()}
          where user_id = ${input.userId}
        `;
        await transaction`
          insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
          values (${input.userId}, 'mfa.enrollment.replace', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: shouldLock ? "locked" : "invalid_or_replayed_current_code", failedAttempts: newFailedAttempts })}::jsonb)
        `;
        return shouldLock
          ? { kind: "locked", lockedUntil: lockUntil ?? undefined }
          : { kind: "invalid_current_code" };
      }
      // Success: reset failed attempts and record the used counter (L-03)
      // to prevent replaying the same TOTP code within the 30-60s window.
      await transaction`
        update mfa_enrollments set failed_attempts = 0, locked_until = null, last_used_counter = ${currentCounter}, updated_at = ${now.toISOString()}
        where user_id = ${input.userId}
      `;
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.enrollment.replace', 'user', ${input.userId}, 'success', ${input.requestId}, '{}'::jsonb)
      `;
    }

    // Store the new secret as PENDING — do not overwrite the existing verified
    // factor until the new one is confirmed (F-05). This prevents an abandoned
    // replacement from leaving the account with no verified MFA factor.
    await transaction`
      insert into mfa_enrollments (user_id, encrypted_secret, pending_encrypted_secret, verified_at, last_used_counter, updated_at)
      values (${input.userId}, ${encrypted}, ${encrypted}, null, null, ${now.toISOString()})
      on conflict (user_id) do update set
        pending_encrypted_secret = excluded.pending_encrypted_secret,
        updated_at = excluded.updated_at
    `;
    await transaction`
      update session set mfa_verified_until = null where user_id = ${input.userId}
    `;
    await transaction`
      insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
      values (${input.userId}, 'mfa.enrollment.start', 'user', ${input.userId}, 'success', ${input.requestId}, '{}'::jsonb)
    `;
    const uri = new URL("otpauth://totp/NTAuth");
    uri.pathname = `/${encodeURIComponent(input.issuer)}:${encodeURIComponent(identity.email)}`;
    uri.searchParams.set("secret", secret);
    uri.searchParams.set("issuer", input.issuer);
    uri.searchParams.set("algorithm", "SHA1");
    uri.searchParams.set("digits", "6");
    uri.searchParams.set("period", String(PERIOD_SECONDS));
    return { kind: "success", totpURI: uri.toString() };
  });
}

export async function verifyMfaEnrollment(
  connection: DatabaseConnection,
  input: {
    applicationSecret: string;
    code: string;
    requestId: string;
    sessionId: string;
    userId: string;
  },
  now = new Date(),
) {
  // F-03: return a discriminated outcome from the transaction callback and
  // throw AFTER commit. Throwing inside client.begin rolls back the
  // failed_attempts/locked_until update and the audit insert (postgres.js
  // rolls back on any throw from the callback).
  const outcome = await connection.client.begin(async (transaction) => {
    const [enrollment] = await transaction<
      {
        encryptedSecret: string;
        pendingEncryptedSecret: string | null;
        failedAttempts: number;
        lockedUntil: Date | string | null;
        verifiedAt: Date | null;
      }[]
    >`
      select encrypted_secret as "encryptedSecret",
             pending_encrypted_secret as "pendingEncryptedSecret",
             failed_attempts as "failedAttempts",
             locked_until as "lockedUntil",
             verified_at as "verifiedAt"
      from mfa_enrollments where user_id = ${input.userId} for update
    `;
    // Must have a pending secret to verify (F-05: pending pattern)
    if (!enrollment || !enrollment.pendingEncryptedSecret) {
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.enrollment.verify', 'user', ${input.userId}, 'denied', ${input.requestId}, '{}'::jsonb)
      `;
      return { kind: "invalid" as const };
    }

    // Check lockout (Opus finding 6)
    const lockedUntil = enrollment.lockedUntil ? new Date(enrollment.lockedUntil) : undefined;
    if (lockedUntil && lockedUntil > now) {
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.enrollment.verify', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: "locked" })}::jsonb)
      `;
      return { kind: "locked" as const, lockedUntil };
    }

    const counter = await matchingCounter(
      await decryptTotpSecret(enrollment.pendingEncryptedSecret, input.applicationSecret),
      input.code,
      now,
    );
    if (counter === undefined) {
      // Count failed attempt toward lockout (Opus finding 6)
      const newFailedAttempts = enrollment.failedAttempts + 1;
      const shouldLock = newFailedAttempts >= MFA_MAX_FAILED_ATTEMPTS;
      const lockUntil = shouldLock ? new Date(now.getTime() + MFA_LOCKOUT_SECONDS * 1_000) : null;
      await transaction`
        update mfa_enrollments
        set failed_attempts = ${shouldLock ? 0 : newFailedAttempts},
            locked_until = ${lockUntil ? lockUntil.toISOString() : null},
            updated_at = ${now.toISOString()}
        where user_id = ${input.userId}
      `;
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.enrollment.verify', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: shouldLock ? "locked" : "invalid", failedAttempts: newFailedAttempts })}::jsonb)
      `;
      if (shouldLock) return { kind: "locked" as const, lockedUntil: lockUntil ?? undefined };
      return { kind: "invalid" as const };
    }
    // Success: swap pending secret into active, clear pending, set verified (F-05)
    await transaction`
      update mfa_enrollments
      set encrypted_secret = pending_encrypted_secret,
          pending_encrypted_secret = null,
          verified_at = ${now.toISOString()},
          last_used_counter = ${counter},
          failed_attempts = 0,
          locked_until = null,
          updated_at = ${now.toISOString()}
      where user_id = ${input.userId}
    `;
    const elevatedUntil = new Date(now.getTime() + MFA_ELEVATION_SECONDS * 1_000);
    await transaction`
      update session set mfa_verified_until = ${elevatedUntil.toISOString()}
      where id = ${input.sessionId} and user_id = ${input.userId} and expires_at > ${now.toISOString()}
    `;
    await transaction`
      insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
      values (${input.userId}, 'mfa.enrollment.verify', 'user', ${input.userId}, 'success', ${input.requestId}, '{}'::jsonb)
    `;
    return { kind: "verified" as const };
  });

  // Throw AFTER the transaction commits so the counter update and audit row persist.
  if (outcome.kind === "locked") throw new MfaLockedError(outcome.lockedUntil);
  if (outcome.kind === "invalid") throw new InvalidMfaChallengeError();
}

export async function enforcePlatformAdminMfa(
  connection: DatabaseConnection,
  input: {
    applicationSecret: string;
    code?: string;
    requestId: string;
    sessionId: string;
    userId: string;
  },
  now = new Date(),
) {
  const result = await connection.client.begin(async (transaction) => {
    const [role] = await transaction<{ exists: boolean }[]>`
      select exists(select 1 from platform_role_assignments where user_id = ${input.userId} and role = 'platform_admin') as exists
    `;
    if (!role?.exists) return { outcome: "not_required" as const };
    const [enrollment] = await transaction<
      {
        encryptedSecret: string;
        failedAttempts: number;
        lastUsedCounter: number | null;
        lockedUntil: Date | string | null;
      }[]
    >`
      select encrypted_secret as "encryptedSecret",
             failed_attempts as "failedAttempts",
             last_used_counter as "lastUsedCounter",
             locked_until as "lockedUntil"
      from mfa_enrollments where user_id = ${input.userId} and verified_at is not null for update
    `;
    if (!enrollment) {
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.challenge', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: "enrollment_required" })}::jsonb)
      `;
      return { outcome: "enrollment_required" as const };
    }

    // Check session elevation FIRST (Opus finding 4): an already-elevated
    // session must not be blocked by a lockout caused by other sessions.
    const [activeSession] = await transaction<{ mfaVerifiedUntil: Date | string | null }[]>`
      select mfa_verified_until as "mfaVerifiedUntil" from session
      where id = ${input.sessionId} and user_id = ${input.userId} and expires_at > ${now.toISOString()}
      for update
    `;
    if (!activeSession) return { outcome: "invalid" as const };
    const mfaVerifiedUntil = activeSession.mfaVerifiedUntil
      ? new Date(activeSession.mfaVerifiedUntil)
      : undefined;
    if (mfaVerifiedUntil && mfaVerifiedUntil > now) {
      return { outcome: "elevated" as const };
    }

    // Check lockout AFTER elevation check (Opus finding 4)
    const lockedUntil = enrollment.lockedUntil ? new Date(enrollment.lockedUntil) : undefined;
    if (lockedUntil && lockedUntil > now) {
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.challenge', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: "locked" })}::jsonb)
      `;
      return { outcome: "locked" as const, lockedUntil };
    }

    // Missing code is not a failed guess (Opus finding 3): return without
    // touching the counter so API clients that prompt on 403 don't lose strikes.
    if (!input.code) return { outcome: "code_required" as const };

    const counter = await matchingCounter(
      await decryptTotpSecret(enrollment.encryptedSecret, input.applicationSecret),
      input.code,
      now,
    );
    if (counter === undefined || (enrollment.lastUsedCounter ?? -1) >= counter) {
      const newFailedAttempts = enrollment.failedAttempts + 1;
      const shouldLock = newFailedAttempts >= MFA_MAX_FAILED_ATTEMPTS;
      const lockUntil = shouldLock ? new Date(now.getTime() + MFA_LOCKOUT_SECONDS * 1_000) : null;
      await transaction`
        update mfa_enrollments
        set failed_attempts = ${shouldLock ? 0 : newFailedAttempts},
            locked_until = ${lockUntil ? lockUntil.toISOString() : null},
            updated_at = ${now.toISOString()}
        where user_id = ${input.userId}
      `;
      await transaction`
        insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
        values (${input.userId}, 'mfa.challenge', 'user', ${input.userId}, 'denied', ${input.requestId}, ${JSON.stringify({ reason: shouldLock ? "locked" : "invalid", failedAttempts: newFailedAttempts })}::jsonb)
      `;
      return shouldLock
        ? { outcome: "locked" as const, lockedUntil: lockUntil ?? undefined }
        : { outcome: "invalid" as const };
    }
    // Success: reset failed attempts
    await transaction`
      update mfa_enrollments set last_used_counter = ${counter}, failed_attempts = 0, locked_until = null, updated_at = ${now.toISOString()}
      where user_id = ${input.userId}
    `;
    const elevatedUntil = new Date(now.getTime() + MFA_ELEVATION_SECONDS * 1_000);
    await transaction`
      update session set mfa_verified_until = ${elevatedUntil.toISOString()}
      where id = ${input.sessionId} and user_id = ${input.userId}
    `;
    await transaction`
      insert into audit_events (actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
      values (${input.userId}, 'mfa.challenge', 'session', ${input.sessionId}, 'success', ${input.requestId}, ${JSON.stringify({ elevatedUntil: elevatedUntil.toISOString() })}::jsonb)
    `;
    return { outcome: "verified" as const };
  });
  const { outcome, lockedUntil } = result;
  if (outcome === "enrollment_required") throw new MfaEnrollmentRequiredError();
  if (outcome === "invalid") throw new InvalidMfaChallengeError();
  if (outcome === "locked") throw new MfaLockedError(lockedUntil);
  if (outcome === "code_required") throw new InvalidMfaChallengeError();
  return outcome;
}
