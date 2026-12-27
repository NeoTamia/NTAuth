import type { RedisClient } from "bun";

export interface RateLimitHit {
  count: number;
  /** Milliseconds until the window resets. */
  resetInMs: number;
}

export interface RateLimitStore {
  /** Counts one hit in a fixed window and returns the new count. */
  hit(key: string, windowMs: number): Promise<RateLimitHit>;
}

// INCR and PEXPIRE in one atomic script: the first hit opens the window.
const HIT_SCRIPT = `local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) ttl = tonumber(ARGV[1]) end
return {count, ttl}`;

export function createRedisRateLimitStore(redis: RedisClient): RateLimitStore {
  return {
    async hit(key, windowMs) {
      const result = (await redis.send("EVAL", [HIT_SCRIPT, "1", key, String(windowMs)])) as [number, number];
      return { count: Number(result[0]), resetInMs: Math.max(1, Number(result[1])) };
    },
  };
}

/** Per-process fixed windows; the fallback while Redis is down. Bounded to avoid memory growth. */
export function createMemoryRateLimitStore(now: () => number = Date.now, maxKeys = 100_000): RateLimitStore {
  const windows = new Map<string, { count: number; resetAt: number }>();
  return {
    async hit(key, windowMs) {
      const time = now();
      let entry = windows.get(key);
      if (!entry || entry.resetAt <= time) {
        if (windows.size >= maxKeys) {
          for (const [candidate, value] of windows) if (value.resetAt <= time) windows.delete(candidate);
          if (windows.size >= maxKeys) windows.delete(windows.keys().next().value as string);
        }
        entry = { count: 0, resetAt: time + windowMs };
        windows.set(key, entry);
      }
      entry.count += 1;
      return { count: entry.count, resetInMs: Math.max(1, entry.resetAt - time) };
    },
  };
}

/**
 * Redis first; on any Redis error the hit is counted in memory instead (SEC-28): limits stay
 * enforced per process and Redis is retried on the next request, so recovery needs no restart.
 */
export function createFallbackRateLimitStore(
  primary: RateLimitStore,
  fallback: RateLimitStore,
  onDegraded: (degraded: boolean) => void
): RateLimitStore {
  let degraded = false;
  return {
    async hit(key, windowMs) {
      try {
        const result = await primary.hit(key, windowMs);
        if (degraded) {
          degraded = false;
          onDegraded(false);
        }
        return result;
      } catch {
        if (!degraded) {
          degraded = true;
          onDegraded(true);
        }
        return fallback.hit(key, windowMs);
      }
    },
  };
}
