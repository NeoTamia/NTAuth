// Every API setting (spec 2.5), validated before a listener opens. Secrets accept a `NAME_FILE`
// form; error messages name the variable, never its value.
import { createKeyring, type Keyring } from "@neotamia/ntauth-database";
import { parseCidrList, type Cidr } from "./security/client-ip";

export interface BetterAuthSecret {
  version: number;
  value: string;
}

export interface ApiEnv {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  databaseUrl: string;
  databasePoolMax: number;
  redisUrl: string;
  /** Canonical issuer, exactly `<origin>/api/auth` (SEC-01). */
  authBaseUrl: string;
  /** Public origin derived from the issuer; never rebuilt from a request. */
  publicOrigin: string;
  betterAuthSecrets: BetterAuthSecret[];
  keyring: Keyring;
  trustedOrigins: string[];
  oauthCorsOrigins: string[];
  trustedProxies: Cidr[];
  rateLimit: { enabled: boolean; overrides: Record<string, { limit: number; windowSeconds: number }> };
  /** OpenAPI document at /openapi: never in production (an IdP keeps its admin surface private). */
  openApiEnabled: boolean;
}

export class EnvError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EnvError";
  }
}

type Source = Record<string, string | undefined>;

async function readSecret(source: Source, name: string): Promise<string | undefined> {
  const direct = source[name];
  if (direct) return direct;
  const file = source[`${name}_FILE`];
  if (!file) return undefined;
  try {
    return (await Bun.file(file).text()).trim();
  } catch {
    throw new EnvError(`${name}_FILE cannot be read`);
  }
}

function parseOrigin(value: string, name: string): string {
  const url = URL.parse(value);
  if (!url || !["http:", "https:"].includes(url.protocol) || url.origin !== value.replace(/\/$/, "")) {
    throw new EnvError(`${name} must contain origins without paths (${"scheme://host[:port]"})`);
  }
  return url.origin;
}

function parseList(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map(entry => entry.trim())
    .filter(Boolean);
}

function parseInteger(value: string | undefined, name: string, fallback: number, min: number, max: number): number {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) throw new EnvError(`${name} is invalid`);
  return parsed;
}

/** `1:<base64 32+ bytes>,0:<...>`; the first entry signs and encrypts, the others only decrypt. */
export function parseBetterAuthSecrets(value: string): BetterAuthSecret[] {
  const entries = parseList(value);
  if (entries.length === 0) throw new EnvError("BETTER_AUTH_SECRETS must contain at least one entry");
  const seen = new Set<number>();
  return entries.map((entry, index) => {
    const separator = entry.indexOf(":");
    const version = Number(entry.slice(0, separator));
    const secret = entry.slice(separator + 1);
    if (separator < 1 || !Number.isInteger(version) || version < 0 || String(version) !== entry.slice(0, separator)) {
      throw new EnvError(`BETTER_AUTH_SECRETS entry ${index + 1} must look like <version>:<secret>`);
    }
    if (seen.has(version)) throw new EnvError(`BETTER_AUTH_SECRETS declares version ${version} twice`);
    seen.add(version);
    const bytes = /^[A-Za-z0-9+/_-]+={0,2}$/.test(secret) ? Buffer.from(secret, "base64") : Buffer.alloc(0);
    if (bytes.byteLength < 32)
      throw new EnvError(`BETTER_AUTH_SECRETS version ${version} must be at least 32 base64 bytes`);
    return { version, value: secret };
  });
}

/** `RATE_LIMIT_<RULE_ID>=<limit>/<windowSeconds>`, for example RATE_LIMIT_OAUTH_AUTHORIZE_IP=60/60. */
function parseRateLimitOverrides(source: Source): Record<string, { limit: number; windowSeconds: number }> {
  const overrides: Record<string, { limit: number; windowSeconds: number }> = {};
  for (const [name, value] of Object.entries(source)) {
    if (!name.startsWith("RATE_LIMIT_") || name === "RATE_LIMIT_ENABLED" || value === undefined) continue;
    const match = /^(\d{1,7})\/(\d{1,6})$/.exec(value.trim());
    if (!match || Number(match[1]) < 1 || Number(match[2]) < 1)
      throw new EnvError(`${name} must look like <limit>/<seconds>`);
    overrides[name.slice("RATE_LIMIT_".length).toLowerCase()] = {
      limit: Number(match[1]),
      windowSeconds: Number(match[2]),
    };
  }
  return overrides;
}

export async function loadApiEnv(source: Source = process.env): Promise<ApiEnv> {
  const nodeEnv = (source.NODE_ENV ?? "development") as ApiEnv["nodeEnv"];
  if (!["development", "test", "production"].includes(nodeEnv)) throw new EnvError("NODE_ENV is invalid");
  const production = nodeEnv === "production";

  // Better Auth would silently use these as a legacy decryption key: refuse them (SEC-15).
  if (source.BETTER_AUTH_SECRET || source.BETTER_AUTH_SECRET_FILE || source.AUTH_SECRET) {
    throw new EnvError(
      "BETTER_AUTH_SECRET is not supported: use versioned BETTER_AUTH_SECRETS (<version>:<secret>,...)"
    );
  }

  const databaseUrl = await readSecret(source, "DATABASE_URL");
  if (!databaseUrl) throw new EnvError("DATABASE_URL or DATABASE_URL_FILE is required");
  const parsedDatabaseUrl = URL.parse(databaseUrl);
  if (
    !parsedDatabaseUrl ||
    !["postgres:", "postgresql:"].includes(parsedDatabaseUrl.protocol) ||
    !parsedDatabaseUrl.hostname ||
    parsedDatabaseUrl.pathname.length < 2
  ) {
    throw new EnvError("DATABASE_URL must be a PostgreSQL URL with a database name");
  }

  const redisUrl = await readSecret(source, "REDIS_URL");
  if (!redisUrl) throw new EnvError("REDIS_URL or REDIS_URL_FILE is required");
  const parsedRedis = URL.parse(redisUrl);
  if (!parsedRedis || !["redis:", "rediss:"].includes(parsedRedis.protocol)) {
    throw new EnvError("REDIS_URL must be a redis:// or rediss:// URL");
  }

  const authBaseUrl = source.AUTH_BASE_URL ?? "";
  const issuer = URL.parse(authBaseUrl);
  if (!issuer || issuer.href.replace(/\/$/, "") !== `${issuer.origin}/api/auth` || authBaseUrl.endsWith("/")) {
    throw new EnvError("AUTH_BASE_URL must be exactly <origin>/api/auth");
  }
  if (!["http:", "https:"].includes(issuer.protocol)) throw new EnvError("AUTH_BASE_URL must use http or https");
  if (production && issuer.protocol !== "https:") throw new EnvError("AUTH_BASE_URL must use https in production");

  const secretsValue = await readSecret(source, "BETTER_AUTH_SECRETS");
  if (!secretsValue) throw new EnvError("BETTER_AUTH_SECRETS or BETTER_AUTH_SECRETS_FILE is required");
  const betterAuthSecrets = parseBetterAuthSecrets(secretsValue);

  const keysValue = await readSecret(source, "DATA_ENCRYPTION_KEYS");
  if (!keysValue) throw new EnvError("DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEYS_FILE is required");
  let keyring: Keyring;
  try {
    keyring = createKeyring(keysValue);
  } catch (error) {
    throw new EnvError(error instanceof Error ? error.message : "DATA_ENCRYPTION_KEYS is invalid");
  }

  const trustedOrigins = parseList(source.TRUSTED_ORIGINS).map(origin => parseOrigin(origin, "TRUSTED_ORIGINS"));
  if (trustedOrigins.length === 0) trustedOrigins.push(issuer.origin);
  const oauthCorsOrigins = parseList(source.OAUTH_CORS_ORIGINS).map(origin =>
    parseOrigin(origin, "OAUTH_CORS_ORIGINS")
  );

  let trustedProxies: Cidr[];
  try {
    trustedProxies = parseCidrList(source.TRUSTED_PROXY_CIDRS ?? "");
  } catch {
    throw new EnvError("TRUSTED_PROXY_CIDRS must contain IPv4 or IPv6 CIDR blocks");
  }

  // Under Nook (NOOK_URL is set), HOST and PORT are the allocated route and win over .env.
  const nook = source.NOOK_URL ? source : {};
  const port = parseInteger(nook.PORT ?? source.API_PORT, "API_PORT", 8080, 1, 65_535);

  return {
    nodeEnv,
    host: nook.HOST ?? source.API_HOST ?? "0.0.0.0",
    port,
    databaseUrl,
    databasePoolMax: parseInteger(source.DATABASE_POOL_MAX, "DATABASE_POOL_MAX", 10, 1, 200),
    redisUrl,
    authBaseUrl,
    publicOrigin: issuer.origin,
    betterAuthSecrets,
    keyring,
    trustedOrigins,
    oauthCorsOrigins,
    trustedProxies,
    rateLimit: { enabled: source.RATE_LIMIT_ENABLED !== "false", overrides: parseRateLimitOverrides(source) },
    openApiEnabled: !production && source.OPENAPI_ENABLED !== "false",
  };
}
