import { describe, expect, test } from "bun:test";
import { createKeyring, generateKeyEntry, KeyringError } from "@/keyring";

describe("SEC-15 keyring", () => {
  const v1 = generateKeyEntry(1);
  const v2 = generateKeyEntry(2);

  test("SEC-15 encrypts with the first key in the v<n>:<iv>:<ciphertext> format", () => {
    const keyring = createKeyring(`${v2},${v1}`);
    const value = keyring.encrypt("totp", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
    expect(value).toMatch(/^v2:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+$/);
    expect(value).not.toContain("JBSWY3DP");
    expect(keyring.decrypt("totp", value)).toBe("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
    expect(keyring.encrypt("totp", "x")).not.toBe(keyring.encrypt("totp", "x"));
  });

  test("SEC-15 old versions keep decrypting after a rotation, then can be retired", () => {
    const before = createKeyring(v1);
    const stored = before.encrypt("outbox", "payload");
    const rotated = createKeyring(`${v2},${v1}`);
    expect(rotated.decrypt("outbox", stored)).toBe("payload");
    expect(rotated.needsReencryption(stored)).toBe(true);
    const reencrypted = rotated.encrypt("outbox", rotated.decrypt("outbox", stored));
    expect(rotated.needsReencryption(reencrypted)).toBe(false);
    const retired = createKeyring(v2);
    expect(retired.decrypt("outbox", reencrypted)).toBe("payload");
    expect(() => retired.decrypt("outbox", stored)).toThrow("v1 is not in DATA_ENCRYPTION_KEYS");
  });

  test("SEC-15 purposes use distinct subkeys and tampering is detected", () => {
    const keyring = createKeyring(v1);
    const totp = keyring.encrypt("totp", "secret");
    expect(() => keyring.decrypt("outbox", totp)).toThrow(KeyringError);
    const [version, iv, body] = totp.split(":");
    const flipped = `${version}:${iv}:${(body ?? "").startsWith("A") ? `B${body?.slice(1)}` : `A${body?.slice(1)}`}`;
    expect(() => keyring.decrypt("totp", flipped)).toThrow(KeyringError);
  });

  test("SEC-15 invalid configurations fail without echoing key material", () => {
    const short = `v1:${Buffer.alloc(16).toString("base64")}`;
    for (const value of ["", "1:abc", short, `${v1},${v1}`]) {
      let message = "";
      try {
        createKeyring(value);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message.length).toBeGreaterThan(0);
      expect(message).not.toContain(v1.slice(3, 20));
    }
  });
});
