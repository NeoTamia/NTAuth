// V2-09 (audit v2): per-session limits follow the session Better Auth reads, whatever the cookie
// spelling, and an IP ceiling bounds them anyway.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: counting is what these tests check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime, createUserWithPassword } from "../support/runtime";

let runtime: Runtime;
let peer = "192.0.2.70";

beforeAll(async () => {
  runtime = await createTestRuntime({ overrides: { peerAddress: () => peer } });
});

afterAll(async () => {
  await runtime.close();
});

const WRONG = { currentPassword: "wrong-guess-xxxxxxxx", newPassword: "N3w-passphrase-long-enough!" };

async function change(cookie: string, body: unknown = WRONG): Promise<number> {
  const response = await runtime.app.handle(
    new Request(`${TEST_ORIGIN}/api/v1/password/change`, {
      method: "POST",
      headers: { origin: TEST_ORIGIN, "content-type": "application/json", cookie },
      body: JSON.stringify(body),
    })
  );
  return response.status;
}

async function session(email: string) {
  const user = await createUserWithPassword(runtime, { email });
  const response = await runtime.app.handle(
    new Request(`${TEST_ORIGIN}/api/auth/sign-in/email`, {
      method: "POST",
      headers: { origin: TEST_ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ email: user.email, password: user.password }),
    })
  );
  const pair =
    (response.headers.getSetCookie().find(value => value.includes("session_token=")) ?? "").split(";")[0] ?? "";
  const separator = pair.indexOf("=");
  return { user, name: pair.slice(0, separator), value: pair.slice(separator + 1) };
}

/** The same value with its `index`-th character percent-encoded. */
const encodedAt = (value: string, index: number) =>
  `${value.slice(0, index)}%${(value.codePointAt(index) ?? 0).toString(16).toUpperCase().padStart(2, "0")}${value.slice(index + 1)}`;

describe("V2-09 per-session limits", () => {
  test("SEC-25 V2-09 re-encoded or decoyed cookies of one session share its bucket", async () => {
    peer = "192.0.2.71";
    const { name, value } = await session("v2-09-spelling@example.test");
    const other = name.startsWith("__Secure-") ? "better-auth.session_token" : "__Secure-better-auth.session_token";
    const statuses: number[] = [];
    for (let index = 0; index < 12; index += 1) {
      const cookie =
        index % 3 === 0
          ? `${name}=${value}`
          : index % 3 === 1
            ? `${name}=${encodedAt(value, index)}`
            : `${other}=decoy-${index}; ${name}=${value}`;
      statuses.push(await change(cookie));
    }
    // 10 guesses per session in 15 minutes, whatever the spelling.
    expect(statuses.slice(0, 10).every(status => status === 403)).toBe(true);
    expect(statuses.slice(10)).toEqual([429, 429]);
  }, 30_000);

  test("SEC-25 V2-09 an IP ceiling caps password guesses across sessions", async () => {
    peer = "192.0.2.72";
    const statuses: number[] = [];
    for (let round = 0; round < 4; round += 1) {
      const { name, value } = await session(`v2-09-ip-${round}@example.test`);
      for (let index = 0; index < 8; index += 1) statuses.push(await change(`${name}=${value}`));
    }
    expect(statuses.filter(status => status === 403)).toHaveLength(30);
    expect(statuses.slice(30)).toEqual([429, 429]);
  }, 30_000);
});
