// Owned by lot L3: effective-policy cache with Redis generations and the IamInvalidation
// implementation (spec 1.3, v1 `docs/iam/permission-cache.md`). Redis is never the source of
// truth: an entry lives a few seconds, a missing or unreadable entry is resolved again from
// PostgreSQL, and any Redis error falls back to PostgreSQL instead of granting anything (SEC-28).
//
// Keys (one generation per organization, one per organization and service):
//   ntauth:iam:gen:org:{org}                bumped by `group` and `member` invalidations
//   ntauth:iam:gen:scope:{org}:{service}    bumped by `scope` and `policy` invalidations
//   ntauth:iam:eff:{org}:{service}:{user}:{orgGeneration}:{scopeGeneration}
// Bumping a generation makes every entry built on the previous value unreachable at once.
import { createLogger, type Logger, type MetricsRegistry } from "@neotamia/ntauth-observability";
import type { Executor } from "@neotamia/ntauth-database";
import {
  resolveEffectivePolicies,
  type EffectivePoliciesResult,
  type IamInvalidation,
  type IamInvalidationScope,
} from "@neotamia/ntauth-database/repositories/iam";
import type { RedisClient } from "bun";

export const IAM_CACHE_TTL_SECONDS = 5;
/** A generation outlives every entry built on it by far; expiry only bounds the key count. */
const GENERATION_TTL_SECONDS = 86_400;
/** Window in which a retried publication of the same event is not counted twice. */
const EVENT_TTL_SECONDS = 300;
const REDIS_TIMEOUT_MS = 250;
const PREFIX = "ntauth:iam";

const part = (value: string) => encodeURIComponent(value);
const organizationGenerationKey = (organizationId: string) => `${PREFIX}:gen:org:${part(organizationId)}`;
const scopeGenerationKey = (organizationId: string, service: string) =>
  `${PREFIX}:gen:scope:${part(organizationId)}:${part(service)}`;

// KEYS[1] = event marker, KEYS[2..n] = generations. Idempotent per event: a retry after a lost
// reply does not bump twice. Atomic, as every Redis write of the API (no MULTI on a shared client).
const INVALIDATE_SCRIPT = `
if redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[1]) then
  for index = 2, #KEYS do
    redis.call('INCR', KEYS[index])
    redis.call('EXPIRE', KEYS[index], ARGV[2])
  end
  return 1
end
return 0
`;

// KEYS[1] = organization generation, KEYS[2] = scope generation, ARGV[1] = entry key prefix.
// One round trip reads both generations and the entry built on them.
const READ_SCRIPT = `
local organization = redis.call('GET', KEYS[1]) or '0'
local scope = redis.call('GET', KEYS[2]) or '0'
local key = ARGV[1] .. ':' .. organization .. ':' .. scope
return { key, redis.call('GET', key) or '' }
`;

function withTimeout<T>(work: Promise<T>, milliseconds: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("redis timeout")), milliseconds);
  });
  return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
}

/** Generation keys touched by a set of invalidation scopes, deduplicated. */
export function generationKeysOf(scopes: readonly IamInvalidationScope[]): string[] {
  const keys = new Set<string>();
  for (const scope of scopes) {
    if (scope.kind === "scope" || scope.kind === "policy") {
      keys.add(scopeGenerationKey(scope.organizationId, scope.service));
    } else {
      keys.add(organizationGenerationKey(scope.organizationId));
    }
  }
  return [...keys].toSorted();
}

export interface IamInvalidationOptions {
  logger?: Logger;
  attempts?: number;
  retryDelayMs?: number;
}

/**
 * Publishes invalidations by bumping generations. Never throws: the mutation has committed, so a
 * Redis failure is retried, then logged (`iam.invalidation.failed`); stale entries then expire
 * within IAM_CACHE_TTL_SECONDS.
 */
export function createIamInvalidation(redis: RedisClient, options: IamInvalidationOptions = {}): IamInvalidation {
  const logger = options.logger ?? createLogger("api");
  const attempts = options.attempts ?? 3;
  const retryDelayMs = options.retryDelayMs ?? 50;
  return {
    async invalidate(scopes) {
      const keys = generationKeysOf(scopes);
      if (keys.length === 0) return;
      const event = `${PREFIX}:event:${crypto.randomUUID()}`;
      const args = [
        INVALIDATE_SCRIPT,
        String(keys.length + 1),
        event,
        ...keys,
        String(EVENT_TTL_SECONDS),
        String(GENERATION_TTL_SECONDS),
      ];
      for (let attempt = 1; attempt <= attempts; attempt += 1) {
        try {
          // oxlint-disable-next-line eslint/no-await-in-loop -- retries are sequential by definition.
          await withTimeout(redis.send("EVAL", args), REDIS_TIMEOUT_MS);
          return;
        } catch {
          if (attempt < attempts) {
            // oxlint-disable-next-line eslint/no-await-in-loop -- backoff between retries.
            await Bun.sleep(retryDelayMs * attempt);
          }
        }
      }
      logger.warn("iam.invalidation.failed", { generations: keys.length, attempts });
    },
  };
}

export interface EffectivePolicySubject {
  userId: string;
  organizationId: string;
  service: string;
}

export interface EffectivePolicyCache {
  /** Cached resolution, or a fresh one from PostgreSQL; null when the subject has no access. */
  get(subject: EffectivePolicySubject): Promise<EffectivePoliciesResult | null>;
}

function cachedValue(text: string, subject: EffectivePolicySubject): EffectivePoliciesResult | undefined {
  if (!text) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
  const candidate = value as Partial<EffectivePoliciesResult>;
  const matches =
    candidate.organizationId === subject.organizationId &&
    candidate.service === subject.service &&
    candidate.subjectUserId === subject.userId &&
    typeof candidate.etag === "string" &&
    /^"[0-9a-f]{64}"$/.test(candidate.etag) &&
    Array.isArray(candidate.policies) &&
    Array.isArray(candidate.statements) &&
    typeof candidate.conditionContext === "object" &&
    candidate.conditionContext !== null;
  return matches ? (candidate as EffectivePoliciesResult) : undefined;
}

export function createEffectivePolicyCache(deps: {
  redis: RedisClient;
  db: Executor;
  logger: Logger;
  metrics: MetricsRegistry;
  ttlSeconds?: number;
}): EffectivePolicyCache {
  const ttl = String(deps.ttlSeconds ?? IAM_CACHE_TTL_SECONDS);
  let degraded = false;

  function count(result: "hit" | "miss" | "bypass"): void {
    deps.metrics.increment("ntauth_iam_cache_requests_total", "Effective-policy cache lookups", { result });
  }

  function setDegraded(next: boolean): void {
    if (degraded === next) return;
    degraded = next;
    deps.logger.warn("iam.cache.degraded", { degraded });
    deps.metrics.set(
      "ntauth_iam_cache_degraded",
      "1 while effective policies bypass Redis and read PostgreSQL",
      {},
      next ? 1 : 0
    );
  }

  return {
    async get(subject) {
      const prefix = `${PREFIX}:eff:${part(subject.organizationId)}:${part(subject.service)}:${part(subject.userId)}`;
      let entryKey: string;
      try {
        const reply = await withTimeout(
          deps.redis.send("EVAL", [
            READ_SCRIPT,
            "2",
            organizationGenerationKey(subject.organizationId),
            scopeGenerationKey(subject.organizationId, subject.service),
            prefix,
          ]),
          REDIS_TIMEOUT_MS
        );
        if (!Array.isArray(reply) || typeof reply[0] !== "string") throw new Error("unexpected reply");
        setDegraded(false);
        entryKey = reply[0];
        const cached = cachedValue(typeof reply[1] === "string" ? reply[1] : "", subject);
        if (cached) {
          count("hit");
          return cached;
        }
      } catch {
        // Redis down, slow or answering garbage: PostgreSQL decides, nothing is written back.
        setDegraded(true);
        count("bypass");
        return resolveEffectivePolicies(deps.db, subject);
      }
      count("miss");
      const resolved = await resolveEffectivePolicies(deps.db, subject);
      if (resolved) {
        await withTimeout(
          deps.redis.send("SET", [entryKey, JSON.stringify(resolved), "EX", ttl]),
          REDIS_TIMEOUT_MS
        ).catch(() => setDegraded(true));
      }
      return resolved;
    },
  };
}
