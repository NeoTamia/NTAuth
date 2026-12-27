import { RedisClient } from "bun";

/**
 * Shared Bun.RedisClient (S0: EVAL and EVALSHA usable, immediate failure while disconnected).
 * The offline queue is off so a Redis outage fails fast instead of piling up commands; callers
 * fall back or deny (SEC-28). Atomic operations use Lua scripts, never MULTI/EXEC, because the
 * connection is multiplexed.
 */
export function createRedis(url: string): RedisClient {
  return new RedisClient(url, { connectionTimeout: 2_000, autoReconnect: true, enableOfflineQueue: false });
}

/**
 * Connects now and keeps trying while Redis is unreachable, so the API recovers after an outage
 * (or a start before Redis) without a restart. Returns the function that stops the watchdog.
 */
export function keepRedisConnected(redis: RedisClient, onFailure: () => void, intervalMs = 2_000): () => void {
  let connecting = false;
  const attempt = () => {
    if (redis.connected || connecting) return;
    connecting = true;
    redis
      .connect()
      .catch(onFailure)
      .finally(() => {
        connecting = false;
      });
  };
  attempt();
  const timer = setInterval(attempt, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}

export async function isRedisReady(redis: RedisClient): Promise<boolean> {
  try {
    return (await redis.send("PING", [])) === "PONG";
  } catch {
    return false;
  }
}
