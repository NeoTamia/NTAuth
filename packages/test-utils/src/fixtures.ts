// Fixture values are synthetic: reserved `.test` domains and generated passwords (CONTRIBUTING).
let sequence = 0;
const next = () => (sequence += 1);

export function createTestId(prefix = "test"): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

export const fixtures = {
  uuid: (): string => crypto.randomUUID(),
  email: (label = "user"): string => `${label}.${next()}.${crypto.randomUUID().slice(0, 8)}@example.test`,
  name: (label = "Test User"): string => `${label} ${next()}`,
  /** 24 characters: within the 12 to 128 password rule. */
  password: (): string => `Pw-${Buffer.from(crypto.getRandomValues(new Uint8Array(15))).toString("base64url")}`,
  slug: (label = "org"): string => `${label}-${next()}-${crypto.randomUUID().slice(0, 6)}`,
  organizationName: (label = "Acme"): string => `${label} ${next()}`,
  serviceKey: (label = "svc"): string => `${label}-${next()}`,
  /** 32 random bytes in base64url, the shape of invitation and reset tokens. */
  opaqueToken: (): string => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"),
  /** Versioned 32-byte key entry, for DATA_ENCRYPTION_KEYS and BETTER_AUTH_SECRETS in tests. */
  keyEntry: (version: string | number): string =>
    `${version}:${Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")}`,
};
