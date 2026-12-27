// V2-01 (audit v2): a second spelling of a limited route must never reach its handler unlimited.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: counting is what these tests check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime, createUserWithPassword } from "../support/runtime";

let runtime: Runtime;
let peer = "192.0.2.10";

beforeAll(async () => {
  runtime = await createTestRuntime({ overrides: { peerAddress: () => peer } });
});

afterAll(async () => {
  await runtime.close();
});

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  runtime.app.handle(
    new Request(`${TEST_ORIGIN}${path}`, {
      method: "POST",
      headers: { origin: TEST_ORIGIN, "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    })
  );

const jobCount = async () => (await runtime.connection.db.select({ id: schema.jobs.id }).from(schema.jobs)).length;

// Every spelling a proxy, a framework or a client could treat as the canonical route.
const VARIANTS = [
  "/api/v1/password/forgot/",
  "/api/v1/password/forgot//",
  "//api/v1/password/forgot",
  "/api/v1//password/forgot",
  "/api/v1/password%2Fforgot",
  "/api/v1/password%2fforgot",
  "/api/v1/password/forgot;x",
  "/api/v1/password;x/forgot",
  "/api/v1/password/%66orgot",
  "/API/v1/password/forgot",
  "/api/v1/Password/forgot",
  "/api/v1/password/FORGOT",
];

describe("V2-01 one spelling per route", () => {
  test("SEC-25 V2-01 password/forgot: no path variant sends a sixth email", async () => {
    peer = "192.0.2.21";
    const user = await createUserWithPassword(runtime, { email: "v2-01-forgot@example.test" });
    const before = await jobCount();
    for (let index = 0; index < 5; index += 1) {
      expect((await post("/api/v1/password/forgot", { email: user.email })).status).toBe(204);
    }
    for (const variant of VARIANTS) {
      const response = await post(variant, { email: user.email });
      // 404 (not routed) or 429 (counted): never the handler.
      expect({ variant, routed: ![404, 429].includes(response.status) }).toEqual({ variant, routed: false });
    }
    expect((await post("/api/v1/password/forgot", { email: user.email })).status).toBe(429);
    expect((await jobCount()) - before).toBe(5);
  });

  test("SEC-09 V2-01 a trailing slash is not routed and leaves the counters alone", async () => {
    peer = "192.0.2.22";
    const user = await createUserWithPassword(runtime, { email: "v2-01-slash@example.test" });
    const before = await jobCount();
    for (let index = 0; index < 10; index += 1) {
      expect((await post("/api/v1/password/forgot/", { email: user.email })).status).toBe(404);
    }
    expect(await jobCount()).toBe(before);
    for (let index = 0; index < 32; index += 1) {
      expect((await post("/api/v1/mfa/challenge/", { code: "123456" })).status).toBe(404);
    }
  });

  test("SEC-07 V2-01 non-canonical spellings are refused before the CSRF guard and the routes", async () => {
    // The router is case-sensitive: a case variant matches no route (and, under /api/v1, no Origin).
    const caseVariants = new Set(VARIANTS.filter(variant => variant !== variant.toLowerCase()));
    for (const variant of [...VARIANTS, "/api/v1/mfa/challenge/", "/api/v1//mfa/challenge"]) {
      const response = await runtime.app.handle(
        new Request(`${TEST_ORIGIN}${variant}`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: "email=x%40example.test",
        })
      );
      const expected = caseVariants.has(variant) ? [403, 404] : [404];
      expect({ variant, refused: expected.includes(response.status) }).toEqual({ variant, refused: true });
    }
  });

  test("SEC-17 V2-01 the Better Auth whitelist sees the same spelling", async () => {
    for (const variant of [
      "/api/auth/sign-in/email/",
      "/api/auth//sign-in/email",
      "/api/auth/sign-in%2Femail",
      "/api/auth/sign-in/email;x",
      "/api/auth/oauth2/token/",
    ]) {
      const response = await post(variant, { email: "nobody@example.test", password: "x" });
      expect({ variant, status: response.status }).toEqual({ variant, status: 404 });
    }
  });

  test("SEC-25 V2-01 over a real listener, dot segments resolve to the canonical route and count", async () => {
    peer = "192.0.2.23";
    const user = await createUserWithPassword(runtime, { email: "v2-01-dots@example.test" });
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: request => runtime.app.handle(request) });
    try {
      const body = JSON.stringify({ email: user.email });
      // Raw request lines: a fetch client would resolve the dots itself.
      const raw = async (path: string) => {
        const { promise, resolve } = Promise.withResolvers<string>();
        let buffer = "";
        const socket = await Bun.connect({
          hostname: "127.0.0.1",
          port: server.port as number,
          socket: {
            data: (_socket, chunk) => {
              buffer += new TextDecoder().decode(chunk);
            },
            close: () => resolve(buffer),
          },
        });
        socket.write(
          `POST ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: ${TEST_ORIGIN}\r\nContent-Type: application/json\r\n` +
            `Content-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`
        );
        return Number(/^HTTP\/1\.1 (\d{3})/.exec(await promise)?.[1]);
      };
      const statuses: number[] = [];
      for (const path of [
        "/api/v1/password/./forgot",
        "/api/v1/password/%2e/forgot",
        "/api/v1/x/../password/forgot",
        "/api/v1/x/%2E%2E/password/forgot",
        "/api/v1/password\\forgot",
        "/api/v1/password/forgot",
        "/api/v1/password/./forgot",
      ]) {
        statuses.push(await raw(path));
      }
      expect(statuses).toEqual([204, 204, 204, 204, 204, 429, 429]);
    } finally {
      await server.stop(true);
    }
  });
});
