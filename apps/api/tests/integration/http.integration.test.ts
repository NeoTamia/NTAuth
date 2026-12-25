// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { ApiProblemSchema, problemType } from "@neotamia/ntauth-contracts";
import { Value } from "typebox/value";
import { createRuntime, type Runtime } from "@/runtime";
import { TEST_ORIGIN, testApiEnv } from "../support/env";
import { browser, createTestRuntime } from "../support/runtime";

let runtime: Runtime;

beforeAll(async () => {
  runtime = await createTestRuntime({ env: { OAUTH_CORS_ORIGINS: "https://ntscout.example.test" } });
});

afterAll(async () => {
  await runtime.close();
});

function expectProblem(response: Response, body: unknown, code: string) {
  expect(response.headers.get("content-type")).toStartWith("application/problem+json");
  expect(Value.Check(ApiProblemSchema, body)).toBe(true);
  const problem = body as { code: string; type: string; requestId: string };
  expect(problem.code).toBe(code);
  expect(problem.type).toBe(problemType(code));
  expect(problem.requestId).toBe(response.headers.get("x-request-id") ?? "missing");
}

async function call(path: string, init: RequestInit = {}) {
  const response = await runtime.app.handle(new Request(`${TEST_ORIGIN}${path}`, init));
  const text = await response.text();
  return { response, body: text ? (JSON.parse(text) as unknown) : undefined };
}

describe("SEC-06 server request IDs", () => {
  test.each(["x".repeat(129), "../../etc", "89a26784-421d-4ad2-8072-3a926109de8e"])(
    "SEC-06 ignores a client X-Request-Id of %p",
    async supplied => {
      const { response, body } = await call("/nope", { headers: { "x-request-id": supplied } });
      const requestId = response.headers.get("x-request-id");
      expect(requestId).toMatch(/^[0-9a-f-]{36}$/);
      expect(requestId).not.toBe(supplied);
      expect(response.status).toBe(404);
      expectProblem(response, body, "NOT_FOUND");
    }
  );
});

describe("SEC-07 CSRF on /api/v1", () => {
  const json = { "content-type": "application/json" };
  test("SEC-07 a foreign or missing Origin is refused before any route runs", async () => {
    for (const headers of [json, { ...json, origin: "https://evil.neotamia.re" }]) {
      const { response, body } = await call("/api/v1/organizations/x/invitations", {
        method: "POST",
        headers,
        body: "{}",
      });
      expect(response.status).toBe(403);
      expectProblem(response, body, "CSRF_REJECTED");
    }
  });

  test("SEC-07 form and text bodies are refused with the right origin", async () => {
    for (const type of ["application/x-www-form-urlencoded", "text/plain"]) {
      const { response, body } = await call("/api/v1/organizations/x/invitations", {
        method: "POST",
        headers: { origin: TEST_ORIGIN, "content-type": type },
        body: "a=1",
      });
      expect(response.status).toBe(415);
      expectProblem(response, body, "UNSUPPORTED_MEDIA_TYPE");
    }
  });

  test("SEC-07 JSON from the trusted origin reaches routing, GET needs no Origin", async () => {
    const mutation = await call("/api/v1/does-not-exist", {
      method: "POST",
      headers: { origin: TEST_ORIGIN, ...json },
      body: "{}",
    });
    expect(mutation.response.status).toBe(404);
    const read = await call("/api/v1/does-not-exist");
    expect(read.response.status).toBe(404);
  });
});

describe("SEC-17 Better Auth surface", () => {
  const blocked: [string, string][] = [
    ["POST", "/api/auth/sign-up/email"],
    ["POST", "/api/auth/oauth2/register"],
    ["POST", "/api/auth/oauth2/introspect"],
    ["POST", "/api/auth/send-verification-email"],
    ["GET", "/api/auth/verify-email"],
    ["POST", "/api/auth/change-email"],
    ["GET", "/api/auth/token"],
    ["GET", "/api/auth/ok"],
    ["GET", "/api/auth/oauth2/public-client"],
    ["POST", "/api/auth/forget-password"],
    ["POST", "/api/auth/reset-password"],
    ["POST", "/api/auth/update-user"],
    ["POST", "/api/auth/delete-user"],
    ["GET", "/api/auth/sign-in/email"],
    ["POST", "/api/v1/email-verification/request"],
  ];
  test.each(blocked)("SEC-17 %s %s answers 404", async (method, path) => {
    const { response, body } = await call(path, {
      method,
      headers: { origin: TEST_ORIGIN, "content-type": "application/json" },
      ...(method === "POST" ? { body: "{}" } : {}),
    });
    expect(response.status).toBe(404);
    expectProblem(response, body, "NOT_FOUND");
  });

  test("SEC-17 whitelisted paths reach Better Auth", async () => {
    const { response, body } = await call("/api/auth/get-session");
    expect(response.status).toBe(200);
    expect(body ?? null).toBeNull();
  });
});

describe("SEC-18 and SEC-30 response hygiene", () => {
  test("SEC-18 an unexpected error is a 500 problem without details", async () => {
    const original = runtime.auth.handler;
    runtime.auth.handler = async () => {
      throw new Error("connection string postgres://secret@db leaked");
    };
    try {
      const { response, body } = await call("/api/auth/get-session");
      expect(response.status).toBe(500);
      expectProblem(response, body, "INTERNAL_ERROR");
      expect(JSON.stringify(body)).not.toContain("secret");
      expect(JSON.stringify(body)).not.toContain("stack");
    } finally {
      runtime.auth.handler = original;
    }
  });

  test("SEC-30 API responses carry the security headers and no-store", async () => {
    const { response } = await call("/api/v1/x");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("server")).toBeNull();
  });

  test("OAuth CORS is limited to the configured origins and never sends credentials", async () => {
    const allowed = await call("/api/auth/jwks", {
      method: "OPTIONS",
      headers: { origin: "https://ntscout.example.test" },
    });
    expect(allowed.response.status).toBe(204);
    expect(allowed.response.headers.get("access-control-allow-origin")).toBe("https://ntscout.example.test");
    expect(allowed.response.headers.get("access-control-allow-credentials")).toBeNull();
    const foreign = await call("/api/auth/get-session", { headers: { origin: "https://ntscout.example.test" } });
    expect(foreign.response.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("health and readiness", () => {
  test("/health and /ready answer with PostgreSQL and Redis up", async () => {
    expect((await call("/health")).response.status).toBe(200);
    expect((await call("/ready")).response.status).toBe(200);
  });

  test("SEC-28 /ready answers 503 NOT_READY when Redis is down", async () => {
    const dead = createRuntime(await testApiEnv({ REDIS_URL: "redis://127.0.0.1:1" }));
    try {
      const response = await dead.app.handle(new Request(`${TEST_ORIGIN}/ready`));
      expect(response.status).toBe(503);
      expect(((await response.json()) as { code: string }).code).toBe("NOT_READY");
    } finally {
      await dead.close();
    }
  });
});

describe("browser client helper", () => {
  test("keeps the trusted origin on mutations", async () => {
    const response = await browser(runtime).post("/api/v1/nothing", {});
    expect(response.status).toBe(404);
  });
});
