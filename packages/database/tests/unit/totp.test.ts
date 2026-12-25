import { describe, expect, test } from "bun:test";
import { base32Encode as referenceBase32, generateTotp } from "@neotamia/ntauth-test-utils";
import {
  base32Decode,
  base32Encode,
  generateTotpSecret,
  hotpCode,
  matchingTotpCounter,
  otpauthUri,
  totpCode,
  totpCounter,
} from "@/repositories/identity/totp";

// RFC 6238 appendix B, SHA-1 key "12345678901234567890", 8 digits.
const RFC_KEY = new TextEncoder().encode("12345678901234567890");
const RFC_VECTORS: [number, string][] = [
  [59, "94287082"],
  [1_111_111_109, "07081804"],
  [1_111_111_111, "14050471"],
  [1_234_567_890, "89005924"],
  [2_000_000_000, "69279037"],
  [20_000_000_000, "65353130"],
];

describe("TOTP (RFC 6238)", () => {
  test.each(RFC_VECTORS)("RFC 6238 vector at %p seconds", (seconds, expected) => {
    expect(hotpCode(RFC_KEY, totpCounter(new Date(seconds * 1000)), 8)).toBe(expected);
  });

  test("RFC 4226 HOTP vectors", () => {
    const expected = [
      "755224",
      "287082",
      "359152",
      "969429",
      "338314",
      "254676",
      "287922",
      "162583",
      "399871",
      "520489",
    ];
    expect(expected.map((_code, counter) => hotpCode(RFC_KEY, counter))).toEqual(expected);
  });

  test("matches the independent test generator", () => {
    for (let index = 0; index < 50; index += 1) {
      const secret = generateTotpSecret();
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
      const at = new Date(Date.UTC(2026, 11, 25) + index * 7_919_000);
      expect(totpCode(secret, totpCounter(at))).toBe(generateTotp(secret, at));
    }
  });

  test("base32 round trip agrees with the reference encoder", () => {
    for (let length = 0; length < 40; length += 1) {
      const bytes = crypto.getRandomValues(new Uint8Array(length));
      expect(base32Encode(bytes)).toBe(referenceBase32(bytes));
      expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
    }
    expect(() => base32Decode("not base32!")).toThrow();
  });

  test("SEC-04 accepts the current and the previous step only", () => {
    const secret = generateTotpSecret();
    const at = new Date("2026-12-25T10:00:15.000Z");
    const current = totpCounter(at);
    expect(matchingTotpCounter(secret, totpCode(secret, current), at)).toBe(current);
    expect(matchingTotpCounter(secret, totpCode(secret, current - 1), at)).toBe(current - 1);
    for (const counter of [current - 2, current + 1]) {
      const code = totpCode(secret, counter);
      // Skip the rare collision with an accepted step's code.
      if (code === totpCode(secret, current) || code === totpCode(secret, current - 1)) continue;
      expect(matchingTotpCounter(secret, code, at)).toBeUndefined();
    }
    for (const malformed of ["", "12345", "1234567", "12345a", " 123456"]) {
      expect(matchingTotpCounter(secret, malformed, at)).toBeUndefined();
    }
  });

  test("otpauth URI carries issuer, account and parameters", () => {
    const uri = new URL(otpauthUri({ issuer: "NTAuth", accountName: "a+b@example.test", secret: "JBSWY3DPEHPK3PXP" }));
    expect(uri.protocol).toBe("otpauth:");
    expect(uri.host).toBe("totp");
    expect(decodeURIComponent(uri.pathname)).toBe("/NTAuth:a+b@example.test");
    expect(Object.fromEntries(uri.searchParams)).toEqual({
      secret: "JBSWY3DPEHPK3PXP",
      issuer: "NTAuth",
      algorithm: "SHA1",
      digits: "6",
      period: "30",
    });
  });
});
