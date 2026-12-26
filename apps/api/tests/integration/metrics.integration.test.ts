// V2-16 (audit v2): request metrics are labelled by registered route, so unknown paths add no series.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another, then the exposition is read once.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime } from "../support/runtime";

let runtime: Runtime;

beforeAll(async () => {
  runtime = await createTestRuntime();
});

afterAll(async () => {
  await runtime.close();
});

const get = async (path: string) => {
  const response = await runtime.app.handle(new Request(`${TEST_ORIGIN}${path}`));
  await response.text();
  return response.status;
};

const series = async () =>
  (await (await runtime.app.handle(new Request(`${TEST_ORIGIN}/metrics`))).text())
    .split("\n")
    .filter(line => line.startsWith("ntauth_http_request"));

describe("V2-16 bounded route labels", () => {
  test("SEC-31 V2-16 distinct unknown paths share one label", async () => {
    await get("/api/v1/unknown-warmup");
    await get("/api/auth/not-whitelisted");
    await series(); // the scrape itself is a route
    await Bun.sleep(20);
    const before = await series();
    for (let index = 0; index < 100; index += 1) {
      expect(await get(`/api/v1/unknown-${index.toString(36)}-${"q".repeat(40)}`)).toBe(404);
      expect(await get(`/api/auth/unknown-${index}`)).toBe(404);
      expect(await get(`/x${index}/${"segment".repeat(10)}`)).toBe(404);
    }
    await Bun.sleep(20);
    const after = await series();
    expect(after.length).toBe(before.length);
    expect(after.join("\n")).not.toContain("unknown-");
    expect(after.some(line => line.includes('route="unmatched"'))).toBe(true);
  });

  test("SEC-31 V2-16 matched routes keep their pattern", async () => {
    expect(await get("/health")).toBe(200);
    expect(await get("/api/auth/jwks")).toBe(200);
    await Bun.sleep(20);
    const lines = (await series()).join("\n");
    expect(lines).toContain('route="/health"');
    expect(lines).toContain('route="/api/auth/jwks"');
  });
});
