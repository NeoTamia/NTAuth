import { describe, expect, test } from "bun:test";
import { createLogger, createMemoryLogger, sanitizeLogField } from "@/logger";

describe("structured logger", () => {
  test("writes one JSON line with time, level, service and event", () => {
    const lines: string[] = [];
    const logger = createLogger("api", { sink: line => lines.push(line), now: () => new Date(0) });
    logger.info("server.started", { port: 8080 });
    expect(JSON.parse(lines[0] ?? "")).toEqual({
      time: "1970-01-01T00:00:00.000Z",
      level: "info",
      service: "api",
      event: "server.started",
      port: 8080,
    });
  });

  test("SEC-31 redacts secret keys and URL credentials", () => {
    const logger = createMemoryLogger();
    logger.warn("db.failed", {
      password: "hunter2-hunter2",
      refreshToken: "ntauth_refresh_abc",
      code: "123456",
      databaseUrl: "postgres://user:pass@db/app",
    });
    const [line] = logger.lines();
    expect(line).toMatchObject({ password: "[REDACTED]", refreshToken: "[REDACTED]", code: "[REDACTED]" });
    expect(line?.databaseUrl).toBe("postgres://[REDACTED]@db/app");
    expect(JSON.stringify(line)).not.toContain("hunter2");
  });

  test("SEC-31 redacts URL credentials in linear time, whatever precedes the scheme", () => {
    expect(sanitizeLogField("target", "see 1http://user:pass@host/x")).toBe("see 1http://[REDACTED]@host/x");
    expect(sanitizeLogField("target", "a+b.c-d://u:p@h")).toBe("a+b.c-d://[REDACTED]@h");
    const started = performance.now();
    sanitizeLogField("target", `${"a".repeat(50_000)}!`);
    sanitizeLogField("target", "a1".repeat(25_000));
    sanitizeLogField("target", `a://${"x".repeat(50_000)}`);
    expect(performance.now() - started).toBeLessThan(200);
  });

  test("drops non-scalar values, bounds strings and rejects free-form event names", () => {
    const logger = createMemoryLogger();
    // @ts-expect-error objects are refused at compile time; this checks the runtime guard too.
    logger.info("Free text with spaces", { nested: { a: 1 }, long: "x".repeat(1000) });
    const [line] = logger.lines();
    expect(line?.event).toBe("log.invalid_event_name");
    expect(line?.nested).toBeUndefined();
    expect(String(line?.long).length).toBeLessThan(300);
  });

  test("child loggers add fields and respect the minimum level", () => {
    const lines: string[] = [];
    const logger = createLogger("worker", { sink: line => lines.push(line), minLevel: "warn" });
    logger.child({ requestId: "r1" }).info("ignored");
    logger.child({ requestId: "r1" }).error("job.failed");
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] ?? "")).toMatchObject({ requestId: "r1", event: "job.failed" });
  });
});

test("keeps stable error classes readable", () => {
  const logger = createMemoryLogger();
  logger.error("job.failed", { errorCode: "SMTP_TIMEOUT", statusCode: 503 });
  expect(logger.lines()[0]).toMatchObject({ errorCode: "SMTP_TIMEOUT", statusCode: 503 });
});
