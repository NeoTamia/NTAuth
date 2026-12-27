// Independent RFC 6238 implementation for tests, so a bug in the production TOTP code cannot also
// hide in the generator that checks it.
import { createHmac } from "node:crypto";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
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

/** Drops the trailing `=` padding with a loop: a `/=+$/` regex is quadratic on long `=` runs. */
function withoutPadding(input: string): string {
  let end = input.length;
  while (end > 0 && input[end - 1] === "=") end -= 1;
  return input.slice(0, end);
}

export function base32Decode(input: string): Uint8Array {
  const clean = withoutPadding(input).toUpperCase();
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const character of clean) {
    const index = BASE32.indexOf(character);
    if (index === -1) throw new Error("Invalid base32 input");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(output);
}

export interface TotpOptions {
  stepSeconds?: number;
  digits?: number;
  algorithm?: "sha1" | "sha256" | "sha512";
}

export function totpCounter(timeMs: number, stepSeconds = 30): number {
  return Math.floor(timeMs / 1000 / stepSeconds);
}

/** HOTP (RFC 4226) for a raw key and counter. */
export function hotp(
  key: Uint8Array,
  counter: number,
  digits = 6,
  algorithm: TotpOptions["algorithm"] = "sha1"
): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac(algorithm, key).update(message).digest();
  const offset = (digest.at(-1) ?? 0) & 15;
  const binary = (digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return binary.toString().padStart(digits, "0");
}

/** TOTP code for a base32 secret at a given instant. */
export function generateTotp(secretBase32: string, at: Date | number, options: TotpOptions = {}): string {
  const time = typeof at === "number" ? at : at.getTime();
  return hotp(base32Decode(secretBase32), totpCounter(time, options.stepSeconds), options.digits, options.algorithm);
}

/** Random 160-bit secret in the 32-character base32 form NTAuth displays. */
export function randomTotpSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}
