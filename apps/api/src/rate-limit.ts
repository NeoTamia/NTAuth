import type { RedisClientType } from "redis";

/** L-04: derive a domain-separated sub-key from the master secret using HKDF.
 *  Prevents cross-protocol attacks where the same key material is used for
 *  different purposes (session signing, rate-limit HMAC, TOTP encryption). */
export async function deriveSubKey(masterSecret: string, info: string): Promise<string> {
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
      info: new TextEncoder().encode(info),
    },
    masterKey,
    256,
  );
  return Buffer.from(bits).toString("hex");
}

const CONSUME_SCRIPT = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
local ttl = redis.call('TTL', KEYS[1])
if count > tonumber(ARGV[1]) then return {0, ttl, count} end
return {1, ttl, count}
`;
const PEEK_SCRIPT = `
local count = tonumber(redis.call('GET', KEYS[1]) or '0')
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then ttl = tonumber(ARGV[2]) end
if count >= tonumber(ARGV[1]) then return {0, ttl, count} end
return {1, ttl, count}
`;
const FAILURE_SCRIPT = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
if count >= tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], '1', 'EX', ARGV[3])
  redis.call('DEL', KEYS[1])
  return tonumber(ARGV[3])
end
return 0
`;

export type RateLimitDecision = { allowed: boolean; remaining: number; retryAfter: number };
export interface RateLimitStore {
  clearFailures(key: string): Promise<void>;
  consume(key: string, max: number, windowSeconds: number): Promise<RateLimitDecision>;
  lockRetryAfter(key: string): Promise<number>;
  peek(key: string, max: number, windowSeconds: number): Promise<RateLimitDecision>;
  recordFailure(
    failureKey: string,
    lockKey: string,
    threshold: number,
    windowSeconds: number,
    lockSeconds: number,
  ): Promise<number>;
}

type RedisStore = Pick<RedisClientType, "del" | "eval" | "ttl">;

export function createRedisRateLimitStore(options: {
  client: RedisStore;
  connect: () => Promise<void>;
}): RateLimitStore {
  return {
    async clearFailures(key) {
      await options.connect();
      await options.client.del([`${key}:failures`, `${key}:lock`]);
    },
    async consume(key, max, windowSeconds) {
      await options.connect();
      const result = (await options.client.eval(CONSUME_SCRIPT, {
        arguments: [String(max), String(windowSeconds)],
        keys: [key],
      })) as [number, number, number];
      return {
        allowed: result[0] === 1,
        remaining: Math.max(0, max - result[2]),
        retryAfter: Math.max(1, result[1]),
      };
    },
    async lockRetryAfter(key) {
      await options.connect();
      return Math.max(0, await options.client.ttl(`${key}:lock`));
    },
    async peek(key, max, windowSeconds) {
      await options.connect();
      const result = (await options.client.eval(PEEK_SCRIPT, {
        arguments: [String(max), String(windowSeconds)],
        keys: [key],
      })) as [number, number, number];
      return {
        allowed: result[0] === 1,
        remaining: Math.max(0, max - result[2]),
        retryAfter: Math.max(1, result[1]),
      };
    },
    async recordFailure(failureKey, lockKey, threshold, windowSeconds, lockSeconds) {
      await options.connect();
      return Number(
        await options.client.eval(FAILURE_SCRIPT, {
          arguments: [String(threshold), String(windowSeconds), String(lockSeconds)],
          keys: [`${failureKey}:failures`, `${lockKey}:lock`],
        }),
      );
    },
  };
}

type Rule = {
  id: string;
  lockout?: { seconds: number; threshold: number; windowSeconds: number };
  max: number;
  method: string;
  path: string;
  subject: "client_id" | "email" | "token";
  windowSeconds: number;
  /** Consume the subject bucket in check() instead of observe(). For endpoints
   *  that return 2xx on both success and failure (e.g. password forgot returns
   *  202 for any email), the subject must be metered upfront. */
  consumeSubjectInCheck?: boolean;
};

export type RateLimitConfiguration = {
  lockoutSeconds: number;
  lockoutThreshold: number;
  loginMax: number;
  loginWindowSeconds: number;
  oauthMax: number;
  oauthWindowSeconds: number;
  recoveryMax: number;
  recoveryWindowSeconds: number;
};

export const DEFAULT_RATE_LIMIT_CONFIGURATION: RateLimitConfiguration = {
  lockoutSeconds: 15 * 60,
  lockoutThreshold: 8,
  loginMax: 10,
  loginWindowSeconds: 60,
  oauthMax: 30,
  oauthWindowSeconds: 60,
  recoveryMax: 5,
  recoveryWindowSeconds: 5 * 60,
};

function rules(configuration: RateLimitConfiguration): readonly Rule[] {
  return [
    {
      id: "login",
      lockout: {
        seconds: configuration.lockoutSeconds,
        threshold: configuration.lockoutThreshold,
        windowSeconds: configuration.lockoutSeconds,
      },
      max: configuration.loginMax,
      method: "POST",
      path: "/api/auth/sign-in/email",
      subject: "email",
      windowSeconds: configuration.loginWindowSeconds,
    },
    {
      id: "password-forgot",
      consumeSubjectInCheck: true,
      max: configuration.recoveryMax,
      method: "POST",
      path: "/api/v1/password/forgot",
      subject: "email",
      windowSeconds: configuration.recoveryWindowSeconds,
    },
    {
      id: "password-reset",
      max: configuration.recoveryMax * 2,
      method: "POST",
      path: "/api/v1/password/reset",
      subject: "token",
      windowSeconds: configuration.recoveryWindowSeconds,
    },
    {
      id: "invitation-validate",
      max: configuration.recoveryMax * 4,
      method: "GET",
      path: "/api/v1/invitations/validate",
      subject: "token",
      windowSeconds: configuration.recoveryWindowSeconds,
    },
    {
      id: "invitation-accept",
      max: configuration.recoveryMax,
      method: "POST",
      path: "/api/v1/invitations/accept",
      subject: "token",
      windowSeconds: configuration.recoveryWindowSeconds,
    },
    {
      id: "email-verification-request",
      consumeSubjectInCheck: true,
      max: configuration.recoveryMax,
      method: "POST",
      path: "/api/v1/email-verification/request",
      subject: "email",
      windowSeconds: configuration.recoveryWindowSeconds,
    },
    {
      id: "oauth-authorize",
      max: configuration.oauthMax,
      method: "GET",
      path: "/api/auth/oauth2/authorize",
      subject: "client_id",
      windowSeconds: configuration.oauthWindowSeconds,
    },
    {
      id: "oauth-token",
      max: configuration.oauthMax,
      method: "POST",
      path: "/api/auth/oauth2/token",
      subject: "client_id",
      windowSeconds: configuration.oauthWindowSeconds,
    },
  ];
}

type RequestScope = {
  compositeKey: string;
  lockout?: Rule["lockout"];
  ruleId: string;
  subjectKey: string;
  subjectLockKey: string;
  ruleMax: number;
  windowSeconds: number;
  consumeSubjectInCheck: boolean;
};

function rateLimitProblem(retryAfter: number, reason: "locked" | "rate_limited") {
  return Response.json(
    {
      code: reason,
      status: 429,
      title: reason === "locked" ? "Authentication temporarily locked" : "Too many requests",
      type: `urn:ntauth:error:${reason}`,
    },
    {
      headers: { "retry-after": String(Math.max(1, Math.ceil(retryAfter))) },
      status: 429,
    },
  );
}

function unavailableProblem() {
  return Response.json(
    {
      code: "rate_limit_unavailable",
      status: 503,
      title: "Authentication protection is temporarily unavailable",
      type: "urn:ntauth:error:rate_limit_unavailable",
    },
    { headers: { "retry-after": "1" }, status: 503 },
  );
}

function ipToBigInt(ip: string): { value: bigint; family: 4 | 6 } | null {
  // IPv4
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((p) => p > 255)) return null;
    return {
      value:
        (BigInt(parts[0]!) << 24n) |
        (BigInt(parts[1]!) << 16n) |
        (BigInt(parts[2]!) << 8n) |
        BigInt(parts[3]!),
      family: 4,
    };
  }
  // IPv6 (handle full, compressed, and IPv4-mapped forms)
  if (ip.includes(":")) {
    let normalized = ip.toLowerCase();
    // Handle IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1)
    const v4Mapped = normalized.match(/^(.+):(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4Mapped) {
      const prefix = v4Mapped[1]!;
      const parts = v4Mapped.slice(2).map(Number);
      if (parts.some((p) => p > 255)) return null;
      const v4Value =
        (BigInt(parts[0]!) << 24n) |
        (BigInt(parts[1]!) << 16n) |
        (BigInt(parts[2]!) << 8n) |
        BigInt(parts[3]!);
      const hi = (v4Value >> 16n).toString(16);
      const lo = (v4Value & 0xffffn).toString(16);
      normalized = `${prefix}:${hi}:${lo}`;
    }
    // Handle :: compression
    const doubleColon = normalized.indexOf("::");
    if (doubleColon !== -1) {
      const left = normalized.slice(0, doubleColon).split(":").filter(Boolean);
      const right = normalized
        .slice(doubleColon + 2)
        .split(":")
        .filter(Boolean);
      const missing = 8 - left.length - right.length;
      if (missing < 0) return null;
      normalized = [...left, ...Array(missing).fill("0"), ...right].join(":");
    }
    const groups = normalized.split(":");
    if (groups.length !== 8) return null;
    let result = 0n;
    for (const group of groups) {
      const value = Number.parseInt(group || "0", 16);
      if (Number.isNaN(value) || value > 0xffff) return null;
      result = (result << 16n) | BigInt(value);
    }
    return { value: result, family: 6 };
  }
  return null;
}

function cidrMatches(ip: string, cidr: string): boolean {
  const [network, prefixLen] = cidr.split("/");
  if (!network) return false;
  const ipParsed = ipToBigInt(ip);
  const networkParsed = ipToBigInt(network);
  if (ipParsed === null || networkParsed === null) return false;
  // M-01(c): reject cross-family matches (IPv4 vs IPv6)
  if (ipParsed.family !== networkParsed.family) return false;
  const bits = ipParsed.family === 6 ? 128n : 32n;
  const prefix = BigInt(prefixLen ?? (ipParsed.family === 6 ? 128 : 32));
  if (prefix > bits) return false;
  const shift = bits - prefix;
  return ipParsed.value >> shift === networkParsed.value >> shift;
}

function isTrustedProxy(ip: string, trustedCidrs: readonly string[]): boolean {
  return trustedCidrs.some((cidr) => cidrMatches(ip, cidr));
}

function clientAddress(request: Request, trustedCidrs: readonly string[], peerAddress?: string) {
  // F-04: the TCP peer is the only trustworthy source of client identity.
  // Forwarding headers are only honoured when the peer is a configured proxy.
  if (peerAddress) {
    const normalizedPeer = peerAddress.toLowerCase();
    // Direct client (not a trusted proxy): use the peer address, ignore XFF.
    if (!isTrustedProxy(normalizedPeer, trustedCidrs)) return normalizedPeer;
    // Trusted proxy: walk the XFF chain right-to-left for the real client.
    const forwarded = request.headers.get("x-forwarded-for");
    if (forwarded) {
      const hops = forwarded
        .split(",")
        .map((h) => h.trim())
        .filter(Boolean);
      for (let i = hops.length - 1; i >= 0; i--) {
        const value = hops[i];
        if (!value || !/^[0-9a-f:.]{2,45}$/i.test(value)) continue;
        const normalized = value.toLowerCase();
        if (!isTrustedProxy(normalized, trustedCidrs)) return normalized;
      }
      // All hops are trusted proxies — fall back to the peer.
      return normalizedPeer;
    }
    return normalizedPeer;
  }
  // L-04: no peer address available (e.g. non-Bun runtime). Fail closed with
  // a per-request unique bucket instead of a shared "direct" bucket — a shared
  // bucket would let one client DoS everyone. Each request gets its own bucket,
  // which means no rate limiting but also no cross-client DoS.
  if (trustedCidrs.length === 0) return `no-peer:${crypto.randomUUID()}`;
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) {
    const hops = forwarded
      .split(",")
      .map((h) => h.trim())
      .filter(Boolean);
    for (let i = hops.length - 1; i >= 0; i--) {
      const value = hops[i];
      if (!value || !/^[0-9a-f:.]{2,45}$/i.test(value)) continue;
      const normalized = value.toLowerCase();
      if (!isTrustedProxy(normalized, trustedCidrs)) return normalized;
    }
    const leftmost = hops[0];
    if (leftmost && /^[0-9a-f:.]{2,45}$/i.test(leftmost)) return leftmost.toLowerCase();
  }
  return "unknown";
}

function normalizePathname(pathname: string): string {
  // Strip trailing slash (except for root) to prevent rate-limit bypass via /path/
  if (pathname.length > 1 && pathname.endsWith("/")) {
    return pathname.slice(0, -1);
  }
  return pathname;
}

async function requestInput(request: Request): Promise<Record<string, unknown> | null> {
  const url = new URL(request.url);
  if (request.method === "GET") return Object.fromEntries(url.searchParams);
  const contentType = request.headers.get("content-type") ?? "";
  try {
    if (contentType.includes("application/json")) {
      const value = (await request.clone().json()) as unknown;
      return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
    }
    if (contentType.includes("application/x-www-form-urlencoded")) {
      return Object.fromEntries(new URLSearchParams(await request.clone().text()));
    }
  } catch {
    // M-03: return null on parse failure so check() can fail closed instead of
    // silently bucketing into "unknown".
    return null;
  }
  return {};
}

async function keyedHash(secret: string, value: string) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { hash: "SHA-256", name: "HMAC" },
    false,
    ["sign"],
  );
  return Buffer.from(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)),
  ).toString("base64url");
}

export function createRequestRateLimiter(options: {
  configuration?: RateLimitConfiguration;
  keySecret: string;
  store: RateLimitStore;
  trustedProxyCidrs: readonly string[];
}) {
  const scopes = new WeakMap<Request, RequestScope>();
  const configuredRules = rules(options.configuration ?? DEFAULT_RATE_LIMIT_CONFIGURATION);

  async function check(request: Request, peerAddress?: string) {
    const url = new URL(request.url);
    const pathname = normalizePathname(url.pathname);
    const rule = configuredRules.find(
      (candidate) => candidate.method === request.method && candidate.path === pathname,
    );
    if (!rule) return;
    const input = await requestInput(request);
    // M-03: fail closed when the body cannot be parsed for a rule that
    // requires a subject. Silent fallback to "unknown" would collapse all
    // malformed requests into one shared bucket (DoS or bypass).
    if (input === null) {
      return Response.json(
        {
          code: "invalid_request",
          status: 400,
          title: "Request body could not be parsed",
          type: "urn:ntauth:error:invalid_request",
        },
        { status: 400 },
      );
    }
    const subjectValue = input[rule.subject];
    const normalizedSubject =
      typeof subjectValue === "string" && subjectValue.length <= 2_048
        ? subjectValue.trim().toLowerCase()
        : "unknown";
    const [ipHash, subjectHash] = await Promise.all([
      keyedHash(options.keySecret, clientAddress(request, options.trustedProxyCidrs, peerAddress)),
      keyedHash(options.keySecret, normalizedSubject),
    ]);
    const prefix = `ntauth:rate-limit:${rule.id}`;
    const compositeKey = `${prefix}:lock:${subjectHash}:${ipHash}`;
    const subjectKey = `${prefix}:subject:${subjectHash}`;
    // L-02: subject-level lock key — tracks failures across ALL IPs for this
    // subject, preventing distributed attacks from bypassing the lockout.
    const subjectLockKey = `${prefix}:subject-lock:${subjectHash}`;
    scopes.set(request, {
      compositeKey,
      lockout: rule.lockout,
      ruleId: rule.id,
      subjectKey,
      subjectLockKey,
      ruleMax: rule.max,
      windowSeconds: rule.windowSeconds,
      consumeSubjectInCheck: rule.consumeSubjectInCheck ?? false,
    });
    try {
      // Check composite lock first (per subject+IP), then subject lock (per subject).
      const lockedFor = rule.lockout ? await options.store.lockRetryAfter(compositeKey) : 0;
      if (lockedFor > 0) {
        scopes.delete(request);
        return rateLimitProblem(lockedFor, "locked");
      }
      // L-02: also check the subject-level lock (distributed attack protection).
      // Uses a higher threshold (3x) since it spans all IPs.
      if (rule.lockout) {
        const subjectLockedFor = await options.store.lockRetryAfter(`${subjectLockKey}:lock`);
        if (subjectLockedFor > 0) {
          scopes.delete(request);
          return rateLimitProblem(subjectLockedFor, "locked");
        }
      }

      // 1. Consume IP bucket FIRST. If refused, return without touching the
      //    subject bucket — prevents anonymous subject-bucket pinning (F-01).
      const ipDecision = await options.store.consume(
        `${prefix}:ip:${ipHash}`,
        rule.max,
        rule.windowSeconds,
      );
      if (!ipDecision.allowed) {
        scopes.delete(request);
        return rateLimitProblem(ipDecision.retryAfter, "rate_limited");
      }

      // 2. Enforce the subject bucket.
      if (rule.consumeSubjectInCheck) {
        // Recovery endpoints return 2xx on both success and failure, so the
        // subject must be metered here (Opus finding 5).
        const subjectDecision = await options.store.consume(
          subjectKey,
          rule.max * 3,
          rule.windowSeconds,
        );
        if (!subjectDecision.allowed) {
          scopes.delete(request);
          return rateLimitProblem(subjectDecision.retryAfter, "rate_limited");
        }
      } else {
        // Auth endpoints: read-only peek. The subject bucket is consumed in
        // observe() only on failure (status >= 400), so successful logins don't
        // drain the victim's quota and anonymous flooding can't pin it.
        const subjectPeek = await options.store.peek(subjectKey, rule.max * 3, rule.windowSeconds);
        if (!subjectPeek.allowed) {
          scopes.delete(request);
          return rateLimitProblem(subjectPeek.retryAfter, "rate_limited");
        }
      }
    } catch {
      scopes.delete(request);
      return unavailableProblem();
    }
  }

  async function observe(request: Request, status: number) {
    const scope = scopes.get(request);
    if (!scope) return;
    try {
      if (status < 400) {
        if (scope.lockout) {
          await options.store.clearFailures(scope.compositeKey);
          await options.store.clearFailures(`${scope.subjectLockKey}:failures`);
        }
        return;
      }
      // Failed request: consume the subject bucket (unless already metered in
      // check() for recovery routes) and ALWAYS record the lockout failure.
      // Never skip recordFailure based on the subject decision (Opus finding 2).
      if (!scope.consumeSubjectInCheck) {
        await options.store.consume(scope.subjectKey, scope.ruleMax * 3, scope.windowSeconds);
      }
      if (scope.lockout) {
        await options.store.recordFailure(
          scope.compositeKey,
          scope.compositeKey,
          scope.lockout.threshold,
          scope.lockout.windowSeconds,
          scope.lockout.seconds,
        );
        // M-2: only count authentication failures (401/403) toward the
        // subject-level lock. Form errors (400/415) must not count — otherwise
        // an unauthenticated attacker can lock out any account by sending
        // malformed requests from a few IPs (targeted DoS).
        if (status === 401 || status === 403) {
          await options.store.recordFailure(
            `${scope.subjectLockKey}:failures`,
            `${scope.subjectLockKey}:lock`,
            scope.lockout.threshold * 3,
            scope.lockout.windowSeconds,
            scope.lockout.seconds,
          );
        }
      }
    } catch {
      // The next protected request fails closed in check(); response delivery must not be changed.
    }
  }

  return { check, observe };
}

export type RequestRateLimiter = ReturnType<typeof createRequestRateLimiter>;

/**
 * Per-user password verification guard (H-01). Prevents brute-force of the
 * current password on authenticated endpoints (/api/v1/password/change,
 * /api/v1/mfa/enroll) where the global rate limiter cannot extract a
 * per-user subject at check() time.
 *
 * Uses the same Redis store as the global limiter. Failures are tracked per
 * userId; after `threshold` failures within `windowSeconds`, the user is
 * locked out for `lockSeconds`.
 */
export function createPasswordGuard(options: {
  keySecret: string;
  lockSeconds?: number;
  store: RateLimitStore;
  threshold?: number;
  windowSeconds?: number;
}) {
  const threshold = options.threshold ?? 8;
  const windowSeconds = options.windowSeconds ?? 300;
  const lockSeconds = options.lockSeconds ?? 900;

  const guardKey = async (userId: string) =>
    `ntauth:password-guard:${await keyedHash(options.keySecret, userId)}`;

  return {
    async check(userId: string): Promise<{ allowed: boolean; retryAfter: number }> {
      const key = await guardKey(userId);
      const lockedFor = await options.store.lockRetryAfter(`${key}:lock`);
      if (lockedFor > 0) return { allowed: false, retryAfter: lockedFor };
      return { allowed: true, retryAfter: 0 };
    },
    async recordFailure(userId: string): Promise<void> {
      const key = await guardKey(userId);
      await options.store.recordFailure(
        `${key}:failures`,
        `${key}:lock`,
        threshold,
        windowSeconds,
        lockSeconds,
      );
    },
    async clear(userId: string): Promise<void> {
      const key = await guardKey(userId);
      await options.store.clearFailures(`${key}:failures`);
    },
  };
}

export type PasswordGuard = ReturnType<typeof createPasswordGuard>;
