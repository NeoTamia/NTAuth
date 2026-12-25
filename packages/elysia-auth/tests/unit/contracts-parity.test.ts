// Parity with the private contracts package (spec 6.3, L5). The published package must not depend on
// `@neotamia/ntauth-contracts`, so only this test reaches into its sources, by relative path; TypeBox
// is resolved from the contracts package, which declares it.
import { describe, expect, test } from "bun:test";
import { dirname } from "node:path";
import { AccessTokenClaimsSchema, type AccessTokenClaims } from "../../../contracts/src/oauth";
import { EffectivePoliciesSchema, type EffectivePolicies } from "../../../contracts/src/iam";
import { PROBLEMS } from "../../../contracts/src/problems";
import {
  ACCESS_TOKEN_CLAIM_KEYS,
  NTAUTH_PROBLEMS,
  type NTAuthAccessTokenClaims,
  type NTAuthConditionContext,
} from "@/index";
import { bearer, createFakeNTAuth, verifierOptions } from "../support/fake-ntauth";

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
type Expect<T extends true> = T;

// Compile-time parity: the same claim names (plus the optional registered `nbf`) and value types.
export type ClaimNames = Expect<Equal<keyof NTAuthAccessTokenClaims, keyof AccessTokenClaims | "nbf">>;
export type ClaimTypes = Expect<Equal<Omit<NTAuthAccessTokenClaims, "nbf">, AccessTokenClaims>>;
export type ConditionContext = Expect<Equal<NTAuthConditionContext, EffectivePolicies["conditionContext"]>>;

interface ValueModule {
  Value: { Check(schema: unknown, value: unknown): boolean; Errors(schema: unknown, value: unknown): unknown[] };
}

async function typeboxValue(): Promise<ValueModule["Value"]> {
  const contractsDir = dirname(Bun.resolveSync("../../../contracts/src/oauth", import.meta.dir));
  const module = (await import(Bun.resolveSync("typebox/value", contractsDir))) as ValueModule;
  return module.Value;
}

function decodePayload(token: string): unknown {
  return JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString());
}

describe("parity with @neotamia/ntauth-contracts", () => {
  test("the claim set equals AccessTokenClaimsSchema, which is closed", () => {
    const claimKeys: string[] = [...ACCESS_TOKEN_CLAIM_KEYS].toSorted();
    expect(claimKeys).toEqual(Object.keys(AccessTokenClaimsSchema.properties).toSorted());
    // TypeBox keeps schema options on the object without typing them.
    expect((AccessTokenClaimsSchema as { additionalProperties?: unknown }).additionalProperties).toBe(false);
    const required: string[] = [...AccessTokenClaimsSchema.required].toSorted();
    expect(required).toEqual(claimKeys.filter(key => key !== "sid"));
  });

  test("tokens of the fake NTAuth match AccessTokenClaimsSchema", async () => {
    const Value = await typeboxValue();
    const fake = await createFakeNTAuth();
    const claims = decodePayload(await fake.signAccessToken());
    expect(Value.Errors(AccessTokenClaimsSchema, claims)).toEqual([]);
  });

  test("effective policies of the fake NTAuth match EffectivePoliciesSchema and are accepted", async () => {
    const Value = await typeboxValue();
    const fake = await createFakeNTAuth();
    const token = await fake.signAccessToken();
    const verifier = await import("@/index").then(m => m.createNTAuthVerifier(verifierOptions(fake)));
    await verifier.authenticate(bearer(token));
    const call = fake.callsTo("/api/v1/iam/effective-policies")[0];
    if (!call) throw new Error("no effective-policies call");
    const response = await fake.fetch(call.url, { headers: { authorization: `Bearer ${token}` } });
    expect(Value.Errors(EffectivePoliciesSchema, await response.json())).toEqual([]);
  });

  test("shared problem codes keep the API's status and title", () => {
    for (const code of ["AUTHENTICATION_REQUIRED", "INVALID_TOKEN", "FORBIDDEN"] as const) {
      expect(NTAUTH_PROBLEMS[code]).toEqual(PROBLEMS[code]);
    }
    // Resource-server-only codes must not collide with an API code of another meaning.
    expect(Object.hasOwn(PROBLEMS, "INSUFFICIENT_SCOPE")).toBe(false);
    expect(Object.hasOwn(PROBLEMS, "NTAUTH_UNAVAILABLE")).toBe(false);
  });
});
