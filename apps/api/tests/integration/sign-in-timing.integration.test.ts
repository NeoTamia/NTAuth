// V2-05 (audit v2): the sign-in answer time does not tell inactive accounts from unknown ones.
// oxlint-disable eslint/no-await-in-loop -- one sign-in at a time, so the timings do not overlap.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createLogger } from "@neotamia/ntauth-observability";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime, createUserWithPassword } from "../support/runtime";

let runtime: Runtime;

beforeAll(async () => {
  runtime = await createTestRuntime({
    env: { RATE_LIMIT_ENABLED: "false" },
    overrides: { logger: createLogger("api", { minLevel: "error" }) },
  });
});

afterAll(async () => {
  await runtime.close();
});

async function signIn(email: string): Promise<{ ms: number; status: number; body: string }> {
  const started = performance.now();
  const response = await runtime.app.handle(
    new Request(`${TEST_ORIGIN}/api/auth/sign-in/email`, {
      method: "POST",
      headers: { origin: TEST_ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ email, password: "wrong-password-v2-05-123" }),
    })
  );
  const body = await response.text();
  return { ms: performance.now() - started, status: response.status, body };
}

const median = (values: number[]) => values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)] ?? 0;

describe("V2-05 sign-in timing", () => {
  test("SEC-25 V2-05 suspended, deactivated and unverified accounts cost a password hash too", async () => {
    const inactive = [
      await createUserWithPassword(runtime, { status: "suspended" }),
      await createUserWithPassword(runtime, { status: "deactivated" }),
      await createUserWithPassword(runtime, { emailVerified: false }),
    ];
    await signIn("v2-05-warmup@example.test");
    const unknown: number[] = [];
    const refused: number[] = [];
    const bodies = new Set<string>();
    for (let round = 0; round < 5; round += 1) {
      const absent = await signIn(`v2-05-nobody-${round}@example.test`);
      unknown.push(absent.ms);
      bodies.add(`${absent.status} ${absent.body}`);
      for (const user of inactive) {
        const result = await signIn(user.email);
        refused.push(result.ms);
        bodies.add(`${result.status} ${result.body}`);
      }
    }
    // Byte for byte the same answer, and the same order of magnitude of time (a hash costs tens of milliseconds; the
    // refusal without it took a few).
    expect(bodies.size).toBe(1);
    expect(median(refused)).toBeGreaterThan(median(unknown) * 0.5);
  }, 60_000);
});
