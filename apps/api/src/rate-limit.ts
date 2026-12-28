import type { RedisClientType } from "redis";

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

function ipToBigInt(ip: string): bigint | null {
  // IPv4
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((p) => p > 255)) return null;
    return (
      (BigInt(parts[0]!) << 24n) |
      (BigInt(parts[1]!) << 16n) |
      (BigInt(parts[2]!) << 8n) |
      BigInt(parts[3]!)
    );
  }
  // IPv6 (simplified: handle full and compressed forms)
  if (ip.includes(":")) {
    let normalized = ip.toLowerCase();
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
    return result;
  }
  return null;
}

function cidrMatches(ip: string, cidr: string): boolean {
  const [network, prefixLen] = cidr.split("/");
  if (!network) return false;
  const ipValue = ipToBigInt(ip);
  const networkValue = ipToBigInt(network);
  if (ipValue === null || networkValue === null) return false;
  const isIpv6 = ip.includes(":");
  const bits = isIpv6 ? 128n : 32n;
  const prefix = BigInt(prefixLen ?? (isIpv6 ? 128 : 32));
  if (prefix > bits) return false;
  const shift = bits - prefix;
  return ipValue >> shift === networkValue >> shift;
}

function isTrustedProxy(ip: string, trustedCidrs: readonly string[]): boolean {
  return trustedCidrs.some((cidr) => cidrMatches(ip, cidr));
}

function clientAddress(request: Request, trustedCidrs: readonly string[]) {
  if (trustedCidrs.length === 0) return "direct";
  // Walk XFF chain from the RIGHT (most recent proxy append) to find the
  // first untrusted hop. Skip entries that match trusted proxy CIDRs (M6).
  // The leftmost entry is client-controlled and must not be trusted blindly.
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) {
    const hops = forwarded
      .split(",")
      .map((h) => h.trim())
      .filter(Boolean);
    // Walk from right to left, skipping trusted proxies
    for (let i = hops.length - 1; i >= 0; i--) {
      const value = hops[i];
      if (!value || !/^[0-9a-f:.]{2,45}$/i.test(value)) continue;
      const normalized = value.toLowerCase();
      if (!isTrustedProxy(normalized, trustedCidrs)) return normalized;
    }
    // All hops are trusted proxies — the client is the leftmost entry
    const leftmost = hops[0];
    if (leftmost && /^[0-9a-f:.]{2,45}$/i.test(leftmost)) return leftmost.toLowerCase();
  }
  const real = request.headers.get("x-real-ip")?.trim();
  if (real && /^[0-9a-f:.]{2,45}$/i.test(real)) return real.toLowerCase();
  return "unknown";
}

function normalizePathname(pathname: string): string {
  // Strip trailing slash (except for root) to prevent rate-limit bypass via /path/
  if (pathname.length > 1 && pathname.endsWith("/")) {
    return pathname.slice(0, -1);
  }
  return pathname;
}

async function requestInput(request: Request) {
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
    return {};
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

  async function check(request: Request) {
    const url = new URL(request.url);
    const pathname = normalizePathname(url.pathname);
    const rule = configuredRules.find(
      (candidate) => candidate.method === request.method && candidate.path === pathname,
    );
    if (!rule) return;
    const input = await requestInput(request);
    const subjectValue = input[rule.subject];
    const normalizedSubject =
      typeof subjectValue === "string" && subjectValue.length <= 2_048
        ? subjectValue.trim().toLowerCase()
        : "unknown";
    const [ipHash, subjectHash] = await Promise.all([
      keyedHash(options.keySecret, clientAddress(request, options.trustedProxyCidrs)),
      keyedHash(options.keySecret, normalizedSubject),
    ]);
    const prefix = `ntauth:rate-limit:${rule.id}`;
    const compositeKey = `${prefix}:lock:${subjectHash}:${ipHash}`;
    const subjectKey = `${prefix}:subject:${subjectHash}`;
    scopes.set(request, {
      compositeKey,
      lockout: rule.lockout,
      ruleId: rule.id,
      subjectKey,
      ruleMax: rule.max,
      windowSeconds: rule.windowSeconds,
      consumeSubjectInCheck: rule.consumeSubjectInCheck ?? false,
    });
    try {
      const lockedFor = rule.lockout ? await options.store.lockRetryAfter(compositeKey) : 0;
      if (lockedFor > 0) {
        scopes.delete(request);
        return rateLimitProblem(lockedFor, "locked");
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
        if (scope.lockout) await options.store.clearFailures(scope.compositeKey);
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
      }
    } catch {
      // The next protected request fails closed in check(); response delivery must not be changed.
    }
  }

  return { check, observe };
}

export type RequestRateLimiter = ReturnType<typeof createRequestRateLimiter>;
