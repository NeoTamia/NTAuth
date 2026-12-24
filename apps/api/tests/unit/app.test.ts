import { describe, expect, test } from "bun:test";
import { createApp } from "@/app";

describe("API skeleton", () => {
  test("reports liveness", async () => {
    const app = createApp({ corsOrigins: [], isDatabaseReady: async () => true });
    const response = await app.handle(new Request("http://localhost/health"));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "ok" });
  });

  test("answers unknown routes with a problem", async () => {
    const app = createApp({ corsOrigins: [], isDatabaseReady: async () => true });
    const response = await app.handle(new Request("http://localhost/nope"));
    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toStartWith("application/problem+json");
  });
});
