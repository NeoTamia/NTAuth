// Helpers of the end-to-end suite against the real stack (root playwright.config.ts): users seeded
// per project by apps/api/tests/support/e2e-seed.ts, the test RP, TOTP codes for the seeded admins.
import { createHmac } from "node:crypto";
import { expect, type Page, type TestInfo } from "@playwright/test";

export const PASSWORD = process.env.E2E_USER_PASSWORD ?? "";
export const RP_ORIGIN = process.env.E2E_RP_ORIGIN ?? "";
export const ISSUER = process.env.E2E_ISSUER ?? "";
/** Fixed IDs of the seeded organizations (e2e-seed.ts). */
export const ORGANIZATIONS = {
  acme: "0b6f3c2e-6a51-4d0e-9a54-000000000a01",
  beta: "0b6f3c2e-6a51-4d0e-9a54-000000000b02",
} as const;

export type Scenario = "p7" | "solo" | "none" | "refuse" | "back" | "revoke";

/** The seeded user of this scenario for the running project: no test reuses another's consent or grants. */
export function userOf(scenario: Scenario | "admin", testInfo: TestInfo): string {
  return `${scenario}.${testInfo.project.name}@e2e.test`;
}

export async function open(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
}

/** Fills the NTAuth sign-in form the browser is on. */
export async function signInHere(page: Page, email: string): Promise<void> {
  await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mot de passe", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Se connecter" }).click();
}

/** What the RP saw (never a token). */
export async function rpSession(page: Page): Promise<{
  signedIn: boolean;
  claims: Record<string, unknown> | null;
  idClaims: Record<string, unknown> | null;
  exchanges: { grant: string; status: number; error?: string }[];
  callbacksRefused: string[];
}> {
  const response = await page.request.get(`${RP_ORIGIN}/__rp/session`);
  expect(response.ok()).toBe(true);
  return response.json();
}

export async function rpProbe(page: Page, path: "/__rp/replay-code" | "/__rp/replay-refresh") {
  const response = await page.request.post(`${RP_ORIGIN}${path}`);
  return (await response.json()) as { status: number; error: string | null };
}

function base32Decode(value: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of value.replace(/=+$/, "")) bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map(byte => Number.parseInt(byte, 2)));
}

/** RFC 6238 code of the seeded admins' secret at `at` (SHA-1, 6 digits, 30 s). */
export function totp(at = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const digest = createHmac("sha1", base32Decode(process.env.E2E_ADMIN_TOTP_SECRET ?? ""))
    .update(counter)
    .digest();
  const offset = (digest.at(-1) ?? 0) & 0x0f;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

/** Collects CSP violations reported by the browser (SEC-30). */
export function watchCsp(page: Page): string[] {
  const violations: string[] = [];
  page.on("console", message => {
    if (message.type() === "error" && /Content Security Policy/i.test(message.text())) violations.push(message.text());
  });
  return violations;
}
