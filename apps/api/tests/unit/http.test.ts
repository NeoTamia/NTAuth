// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { checkCsrf } from "@/http/csrf";
import { minimizeUserAgent } from "@/auth/user-agent";
import { parseCidrList, resolveClientIp } from "@/security/client-ip";
import { createFallbackRateLimitStore, createMemoryRateLimitStore, createRateLimiter } from "@/security/rate-limit";

const trusted = new Set(["https://auth.example.test"]);
const request = (method: string, headers: Record<string, string> = {}) =>
  new Request("https://auth.example.test/api/v1/x", { method, headers });

describe("SEC-07 CSRF guard", () => {
  test("SEC-07 origin first, then a JSON content type", () => {
    expect(checkCsrf(request("POST"), "/api/v1/x", trusted)).toBe("CSRF_REJECTED");
    expect(checkCsrf(request("POST", { origin: "https://evil.neotamia.re" }), "/api/v1/x", trusted)).toBe(
      "CSRF_REJECTED"
    );
    expect(
      checkCsrf(
        request("POST", { origin: "https://auth.example.test", "content-type": "text/plain" }),
        "/api/v1/x",
        trusted
      )
    ).toBe("UNSUPPORTED_MEDIA_TYPE");
    expect(
      checkCsrf(
        request("POST", { origin: "https://auth.example.test", "content-type": "application/x-www-form-urlencoded" }),
        "/api/v1/x",
        trusted
      )
    ).toBe("UNSUPPORTED_MEDIA_TYPE");
    expect(
      checkCsrf(
        request("PATCH", { origin: "https://auth.example.test", "content-type": "application/json; charset=utf-8" }),
        "/api/v1/x",
        trusted
      )
    ).toBe("allowed");
    expect(checkCsrf(request("DELETE", { origin: "https://auth.example.test" }), "/api/v1/x", trusted)).toBe("allowed");
    expect(checkCsrf(request("GET"), "/api/v1/x", trusted)).toBe("allowed");
    expect(checkCsrf(request("POST"), "/api/auth/sign-in/email", trusted)).toBe("allowed");
  });
});

describe("SEC-32 trusted proxies", () => {
  const proxies = parseCidrList("10.0.0.0/8,::1/128");
  test("SEC-32 a spoofed X-Forwarded-For from an untrusted peer is ignored", () => {
    expect(resolveClientIp("203.0.113.9", "198.51.100.1", proxies)).toBe("203.0.113.9");
    expect(resolveClientIp("10.1.2.3", "198.51.100.1", proxies)).toBe("198.51.100.1");
    expect(resolveClientIp("10.1.2.3", "198.51.100.1, 10.9.9.9", proxies)).toBe("198.51.100.1");
    expect(resolveClientIp("::1", "garbage", proxies)).toBe("::1");
    expect(resolveClientIp("::ffff:10.0.0.1", "198.51.100.7", proxies)).toBe("198.51.100.7");
  });
});

const input = (ip: string) => ({ request: new Request("https://a.test/x", { method: "POST" }), pathname: "/x", ip });

describe("rate limiter", () => {
  const rule = {
    id: "test_ip",
    methods: ["POST"],
    path: "/x",
    limit: 2,
    windowSeconds: 60,
    subject: ({ ip }: { ip: string }) => ip,
  };

  test("counts per hashed subject and reports Retry-After", async () => {
    const limiter = createRateLimiter({ store: createMemoryRateLimitStore(), rules: [rule], enabled: true });
    expect(await limiter.check(input("1.1.1.1"))).toBeUndefined();
    expect(await limiter.check(input("1.1.1.1"))).toBeUndefined();
    const rejection = await limiter.check(input("1.1.1.1"));
    expect(rejection?.ruleId).toBe("test_ip");
    expect(rejection?.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    expect(await limiter.check(input("2.2.2.2"))).toBeUndefined();
  });

  test("SEC-28 falls back to memory when the primary store fails, and recovers", async () => {
    let failing = true;
    const events: boolean[] = [];
    const memory = createMemoryRateLimitStore();
    const primary = {
      async hit(key: string, windowMs: number) {
        if (failing) throw new Error("ERR_REDIS_CONNECTION_CLOSED");
        return memory.hit(`primary:${key}`, windowMs);
      },
    };
    const limiter = createRateLimiter({
      store: createFallbackRateLimitStore(primary, createMemoryRateLimitStore(), degraded => events.push(degraded)),
      rules: [rule],
      enabled: true,
    });
    await limiter.check(input("3.3.3.3"));
    await limiter.check(input("3.3.3.3"));
    expect(await limiter.check(input("3.3.3.3"))).toBeDefined();
    failing = false;
    expect(await limiter.check(input("3.3.3.3"))).toBeUndefined();
    expect(events).toEqual([true, false]);
  });

  test("overrides replace the defaults and disabled limits allow everything", async () => {
    const limiter = createRateLimiter({
      store: createMemoryRateLimitStore(),
      rules: [rule],
      enabled: true,
      overrides: { test_ip: { limit: 1, windowSeconds: 60 } },
    });
    await limiter.check(input("4.4.4.4"));
    expect(await limiter.check(input("4.4.4.4"))).toBeDefined();
    const disabled = createRateLimiter({ store: createMemoryRateLimitStore(), rules: [rule], enabled: false });
    for (let index = 0; index < 5; index += 1) expect(await disabled.check(input("5.5.5.5"))).toBeUndefined();
  });
});

describe("user agent", () => {
  test("keeps the browser family only", () => {
    expect(minimizeUserAgent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")).toBe(
      "Chrome"
    );
    expect(minimizeUserAgent("Mozilla/5.0 Gecko/20100101 Firefox/133.0")).toBe("Firefox");
    expect(minimizeUserAgent("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15")).toBe(
      "Safari"
    );
    expect(minimizeUserAgent("Mozilla/5.0 Chrome/131.0 Safari/537.36 Edg/131.0")).toBe("Edge");
    expect(minimizeUserAgent("curl/8.10")).toBe("Other");
    expect(minimizeUserAgent(undefined)).toBeNull();
  });
});

function sourceFiles(directory: string): string[] {
  return readdirSync(directory).flatMap(entry => {
    const path = join(directory, entry);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith(".ts") ? [path] : [];
  });
}

describe("static rules", () => {
  const sources = sourceFiles(join(import.meta.dir, "../../src"));

  test("SEC-18 only http/problem.ts builds problem documents", () => {
    const offenders = sources.filter(file => {
      if (file.endsWith("http/problem.ts")) return false;
      const text = readFileSync(file, "utf8");
      return (
        text.includes("application/problem+json") || /import\s*\{[^}]*\bproblem\b[^}]*\}\s*from\s*"elysia"/.test(text)
      );
    });
    expect(offenders).toEqual([]);
  });

  test("SEC-06 no source reads the client X-Request-Id header", () => {
    const offenders = sources.filter(file =>
      /headers\.get\(\s*["']x-request-id["']\s*\)/i.test(readFileSync(file, "utf8"))
    );
    expect(offenders).toEqual([]);
  });

  test("SEC-01 no issuer is rebuilt from the request in src/auth", () => {
    const offenders = sources
      .filter(file => file.includes("/src/auth/"))
      .filter(file => /oauthIssuer|new URL\(request\.url\)\.origin/.test(readFileSync(file, "utf8")));
    expect(offenders).toEqual([]);
  });
});
