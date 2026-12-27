import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

/** Each purpose gets its own HKDF subkey, so a TOTP ciphertext never decrypts as an outbox one. */
export type KeyPurpose = "totp" | "outbox";

const ENTRY = /^v([1-9][0-9]{0,5}):([A-Za-z0-9+/_-]+={0,2})$/;
const CIPHERTEXT = /^v([1-9][0-9]{0,5}):([A-Za-z0-9_-]{16}):([A-Za-z0-9_-]+)$/;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export class KeyringError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyringError";
  }
}

export interface Keyring {
  /** Version used for new ciphertexts (the first entry of DATA_ENCRYPTION_KEYS). */
  readonly activeVersion: number;
  readonly versions: readonly number[];
  encrypt(purpose: KeyPurpose, plaintext: string): string;
  /** Throws `KeyringError` when the version is unknown or the ciphertext was altered. */
  decrypt(purpose: KeyPurpose, ciphertext: string): string;
  /** Version of a stored value, or undefined when the value is not a keyring ciphertext. */
  versionOf(ciphertext: string): number | undefined;
  /** True when the value was encrypted with a version other than the active one. */
  needsReencryption(ciphertext: string): boolean;
}

/**
 * Parses `v2:<base64 32 bytes>,v1:<...>` (SEC-15). The first key encrypts, every key decrypts.
 * Error messages never contain key material.
 */
export function createKeyring(value: string): Keyring {
  const entries = value
    .split(",")
    .map(entry => entry.trim())
    .filter(Boolean);
  if (entries.length === 0) throw new KeyringError("DATA_ENCRYPTION_KEYS must contain at least one key");
  const keys = new Map<number, Buffer>();
  const order: number[] = [];
  for (const entry of entries) {
    const match = ENTRY.exec(entry);
    if (!match) throw new KeyringError("DATA_ENCRYPTION_KEYS entries must look like v<version>:<base64 key>");
    const version = Number(match[1]);
    const key = Buffer.from(
      match[2] ?? "",
      match[2]?.includes("-") || match[2]?.includes("_") ? "base64url" : "base64"
    );
    if (key.byteLength !== 32) throw new KeyringError(`DATA_ENCRYPTION_KEYS v${version} must be 32 bytes`);
    if (keys.has(version)) throw new KeyringError(`DATA_ENCRYPTION_KEYS v${version} is declared twice`);
    keys.set(version, key);
    order.push(version);
  }
  const subkeys = new Map<string, Buffer>();
  const subkey = (version: number, purpose: KeyPurpose): Buffer => {
    const cacheKey = `${version}:${purpose}`;
    const cached = subkeys.get(cacheKey);
    if (cached) return cached;
    const master = keys.get(version);
    if (!master) throw new KeyringError(`Encryption key v${version} is not in DATA_ENCRYPTION_KEYS`);
    const derived = Buffer.from(hkdfSync("sha256", master, Buffer.alloc(0), `ntauth:${purpose}`, 32));
    subkeys.set(cacheKey, derived);
    return derived;
  };
  const activeVersion = order[0] as number;

  return {
    activeVersion,
    versions: Object.freeze([...order]),
    encrypt(purpose, plaintext) {
      const iv = randomBytes(IV_BYTES);
      const cipher = createCipheriv("aes-256-gcm", subkey(activeVersion, purpose), iv);
      cipher.setAAD(Buffer.from(`ntauth:${purpose}:v${activeVersion}`));
      const body = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
      return `v${activeVersion}:${iv.toString("base64url")}:${body.toString("base64url")}`;
    },
    decrypt(purpose, ciphertext) {
      const match = CIPHERTEXT.exec(ciphertext);
      if (!match) throw new KeyringError("Value is not a keyring ciphertext");
      const version = Number(match[1]);
      const iv = Buffer.from(match[2] ?? "", "base64url");
      const body = Buffer.from(match[3] ?? "", "base64url");
      if (iv.byteLength !== IV_BYTES || body.byteLength < TAG_BYTES) throw new KeyringError("Ciphertext is truncated");
      try {
        const decipher = createDecipheriv("aes-256-gcm", subkey(version, purpose), iv);
        decipher.setAAD(Buffer.from(`ntauth:${purpose}:v${version}`));
        decipher.setAuthTag(body.subarray(body.byteLength - TAG_BYTES));
        return Buffer.concat([
          decipher.update(body.subarray(0, body.byteLength - TAG_BYTES)),
          decipher.final(),
        ]).toString("utf8");
      } catch (error) {
        if (error instanceof KeyringError) throw error;
        throw new KeyringError(`Ciphertext v${version} could not be decrypted`);
      }
    },
    versionOf(ciphertext) {
      const match = CIPHERTEXT.exec(ciphertext);
      return match ? Number(match[1]) : undefined;
    },
    needsReencryption(ciphertext) {
      const version = this.versionOf(ciphertext);
      return version !== undefined && version !== activeVersion;
    },
  };
}

/** Random development or test key entry; production keys come from a secret file. */
export function generateKeyEntry(version: number): string {
  return `v${version}:${randomBytes(32).toString("base64")}`;
}
