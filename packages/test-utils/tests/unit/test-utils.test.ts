import { describe, expect, test } from "bun:test";
import { HOUR, createTestClock } from "@/clock";
import { fixtures } from "@/fixtures";
import { createTestHttpClient } from "@/http";
import { createPkcePair, pkceChallenge } from "@/pkce";
import { base32Decode, base32Encode, generateTotp, hotp, randomTotpSecret } from "@/totp";

describe("TOTP test generator", () => {
  // RFC 6238 appendix B, SHA-1, 8 digits.
  const rfcKey = new TextEncoder().encode("12345678901234567890");
  test.each([
    [59, "94287082"],
    [1111111109, "07081804"],
    [1234567890, "89005924"],
    [20000000000, "65353130"],
  ])("matches the RFC 6238 vector at %i", (seconds, expected) => {
    expect(hotp(rfcKey, Math.floor(seconds / 30), 8)).toBe(expected);
    expect(generateTotp(base32Encode(rfcKey), seconds * 1000, { digits: 8 })).toBe(expected);
  });

  test("round-trips base32 and generates 32-character secrets", () => {
    const secret = randomTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(base32Encode(base32Decode(secret))).toBe(secret);
    expect(generateTotp(secret, Date.now())).toMatch(/^\d{6}$/);
  });
});

describe("PKCE", () => {
  test("matches the RFC 7636 appendix B example", async () => {
    expect(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    const pair = await createPkcePair();
    expect(pair.verifier.length).toBeGreaterThanOrEqual(43);
    expect(pair.challenge).toBe(await pkceChallenge(pair.verifier));
  });
});

describe("test clock", () => {
  test("advances deterministically", () => {
    const clock = createTestClock("2026-12-25T00:00:00.000Z");
    clock.advance(HOUR);
    expect(clock.now().toISOString()).toBe("2026-12-25T01:00:00.000Z");
  });
});

describe("test HTTP client", () => {
  test("keeps cookies, sends the origin on mutations and decodes problems", async () => {
    const seen: Request[] = [];
    const client = createTestHttpClient(
      {
        handle(request) {
          seen.push(request);
          if (request.method === "POST")
            return new Response(JSON.stringify({ code: "X", type: "x", title: "X", status: 400 }), {
              status: 400,
              headers: { "content-type": "application/problem+json" },
            });
          return new Response("{}", {
            headers: { "content-type": "application/json", "set-cookie": "sid=abc; HttpOnly" },
          });
        },
      },
      { baseUrl: "https://auth.example.test" }
    );
    await client.get("/a");
    const response = await client.post("/b", { a: 1 });
    expect(seen[1]?.headers.get("cookie")).toBe("sid=abc");
    expect(seen[1]?.headers.get("origin")).toBe("https://auth.example.test");
    expect(seen[0]?.headers.get("origin")).toBeNull();
    expect(response.problem?.code).toBe("X");
  });

  test("fixtures are synthetic", () => {
    expect(fixtures.email()).toEndWith("@example.test");
    expect(fixtures.password().length).toBeGreaterThanOrEqual(12);
    expect(fixtures.opaqueToken()).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
