// TOTP (RFC 6238 over RFC 4226 HOTP, HMAC-SHA1, 6 digits, 30 s steps), as authenticator apps
// expect it. Ported from the v1 `mfa.ts`; the tests check it against an independent generator
// (`@neotamia/ntauth-test-utils`) and the RFC 6238 vectors.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const TOTP_STEP_SECONDS = 30;
export const TOTP_DIGITS = 6;
/** 160-bit secrets, displayed as 32 base32 characters (`MfaEnrollmentStartedSchema`). */
const SECRET_BYTES = 20;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

/** Drops the trailing `=` padding with a loop: a `/=+$/` regex is quadratic on long `=` runs. */
function withoutPadding(input: string): string {
  let end = input.length;
  while (end > 0 && input[end - 1] === "=") end -= 1;
  return input.slice(0, end);
}

export function base32Decode(input: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const character of withoutPadding(input).toUpperCase()) {
    const index = BASE32.indexOf(character);
    if (index < 0) throw new Error("Invalid base32 secret");
    value = ((value << 5) | index) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(output);
}

export function generateTotpSecret(): string {
  return base32Encode(randomBytes(SECRET_BYTES));
}

export function totpCounter(at: Date, stepSeconds = TOTP_STEP_SECONDS): number {
  return Math.floor(at.getTime() / 1000 / stepSeconds);
}

/** HOTP value of `counter` for a raw key. */
export function hotpCode(key: Uint8Array, counter: number, digits = TOTP_DIGITS): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", key).update(message).digest();
  const offset = (digest.at(-1) ?? 0) & 15;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export function totpCode(secret: string, counter: number): string {
  return hotpCode(base32Decode(secret), counter);
}

/**
 * Step matched by `code`: the current step or the previous one only (SEC-04), so a code stays
 * usable for 30 to 60 seconds. Both candidates are always compared, in constant time, so the
 * answer time does not tell which step matched. Replay checks are the caller's job.
 */
export function matchingTotpCounter(secret: string, code: string, at: Date): number | undefined {
  if (!/^[0-9]{6}$/.test(code)) return undefined;
  const key = base32Decode(secret);
  const current = totpCounter(at);
  const submitted = Buffer.from(code);
  let matched: number | undefined;
  for (const counter of [current, current - 1]) {
    const candidate = Buffer.from(hotpCode(key, counter));
    if (timingSafeEqual(candidate, submitted) && matched === undefined) matched = counter;
  }
  return matched;
}

/** `otpauth://` URI for the QR code (Key Uri Format): issuer prefix in the label and as a parameter. */
export function otpauthUri(input: { issuer: string; accountName: string; secret: string }): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.accountName)}`;
  const query = new URLSearchParams({
    secret: input.secret,
    issuer: input.issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DIGITS),
    period: String(TOTP_STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}
