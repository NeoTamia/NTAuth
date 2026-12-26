import type { RateLimitStore } from "./store";
import type { RateLimitInput, RateLimitRule } from "./types";

export interface RateLimitRejection {
  ruleId: string;
  retryAfterSeconds: number;
  /** A lockout rule was crossed by this very request (first rejection of the window): audit it. */
  lockedNow: boolean;
}

export interface RateLimiter {
  /** Counts the request against every matching rule; returns the first exceeded one. */
  check(input: RateLimitInput): Promise<RateLimitRejection | undefined>;
  /** Smallest `maxBodyBytes` of the rules matching the request, even with rate limits disabled. */
  maxBodyBytes(input: Pick<RateLimitInput, "request" | "pathname">): number | undefined;
}

function sha256(value: string): string {
  return new Bun.CryptoHasher("sha256").update(value).digest("hex");
}

function matches(rule: RateLimitRule, input: Pick<RateLimitInput, "request" | "pathname">): boolean {
  if (!rule.methods.includes(input.request.method)) return false;
  return typeof rule.path === "string" ? rule.path === input.pathname : rule.path.test(input.pathname);
}

export function createRateLimiter(options: {
  store: RateLimitStore;
  rules: readonly RateLimitRule[];
  enabled: boolean;
  overrides?: Readonly<Record<string, { limit: number; windowSeconds: number }>>;
}): RateLimiter {
  const rules = options.rules.map(rule => ({ ...rule, ...options.overrides?.[rule.id] }));
  return {
    maxBodyBytes(input) {
      let limit: number | undefined;
      for (const rule of rules) {
        if (rule.maxBodyBytes !== undefined && matches(rule, input))
          limit = Math.min(limit ?? Infinity, rule.maxBodyBytes);
      }
      return limit;
    },
    async check(input) {
      if (!options.enabled) return undefined;
      for (const rule of rules) {
        if (!matches(rule, input)) continue;
        // oxlint-disable-next-line eslint/no-await-in-loop -- rules are evaluated in order and stop at the first rejection.
        const subject = await rule.subject(input);
        if (subject === undefined) continue;
        // oxlint-disable-next-line eslint/no-await-in-loop -- see above.
        const hit = await options.store.hit(`ntauth:rl:${rule.id}:${sha256(subject)}`, rule.windowSeconds * 1000);
        if (hit.count > rule.limit) {
          return {
            ruleId: rule.id,
            retryAfterSeconds: Math.max(1, Math.ceil(hit.resetInMs / 1000)),
            lockedNow: rule.lockout === true && hit.count === rule.limit + 1,
          };
        }
      }
      return undefined;
    },
  };
}
