// Frozen by the socle (spec 6.5): lot L1 writes the rules in rules.ts with this shape.

export interface RateLimitInput {
  request: Request;
  pathname: string;
  /** Client IP after the trusted-proxy rules (SEC-32). */
  ip: string;
}

export interface RateLimitRule {
  /** Stable lowercase ID; `RATE_LIMIT_<ID>=<limit>/<seconds>` overrides the defaults. */
  id: string;
  methods: readonly string[];
  /** Exact pathname, or a pattern for parameterised routes. */
  path: string | RegExp;
  limit: number;
  windowSeconds: number;
  /**
   * Subject of the bucket (IP, token, email...), hashed with SHA-256 before it reaches a store
   * key, so keys never contain a token or a `client_id` in clear (SEC-09). Return undefined to
   * skip the rule for this request. Read the body from `request.clone()`.
   */
  subject(input: RateLimitInput): string | undefined | Promise<string | undefined>;
}
