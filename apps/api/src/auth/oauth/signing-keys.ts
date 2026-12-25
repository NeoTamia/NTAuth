// Signing key administration (P9, SEC-35): lazy rotation every 90 days is Better Auth's (the newest
// live key signs; an expired one triggers a new key), the manual rotation is NTAuth's. A scheduled
// rotation keeps the retired keys published for 24 h, so tokens signed just before it stay valid
// until they expire. An emergency rotation (compromised key, V2-03) withdraws them at once: out of
// the JWKS and refused by the verifier, so tokens forged with the leaked key stop working.
import type { SigningKey } from "@neotamia/ntauth-contracts";
import { recordAudit } from "@neotamia/ntauth-database";
import type { Auth } from "../better-auth";
import {
  createSigningKey,
  isSigningKeyPublished,
  readSigningKeys,
  retireSigningKey,
  withdrawSigningKey,
} from "./better-auth-internals";
import { SIGNING_KEYS } from "./config";
import type { OAuthRuntime } from "./context";

export async function listSigningKeys(runtime: Pick<OAuthRuntime, "db" | "clock">): Promise<SigningKey[]> {
  const now = runtime.clock.now();
  const keys = (await readSigningKeys(runtime.db)).filter(key => isSigningKeyPublished(key, now));
  const active = keys.find(key => key.alg === SIGNING_KEYS.alg && (!key.expiresAt || key.expiresAt > now));
  return keys.map(key => ({
    kid: key.kid,
    alg: SIGNING_KEYS.alg,
    createdAt: key.createdAt,
    expiresAt: key.expiresAt,
    active: key.kid === active?.kid,
  }));
}

/**
 * The first signing key, created at bootstrap rather than by the first token request (SEC-35:
 * concurrent first requests must not mint two keys). Returns the active `kid`.
 */
export async function ensureSigningKey(auth: Auth, runtime: Pick<OAuthRuntime, "db" | "clock">): Promise<string> {
  const existing = (await listSigningKeys(runtime)).find(key => key.active);
  return existing?.kid ?? createSigningKey(auth);
}

/**
 * Manual rotation: a new key signs from now on. `scheduled`: the previous keys stop signing and stay
 * published 24 h. `emergency`: every previous key still published is withdrawn now, so the tokens it
 * signed (genuine or forged) are refused from this request on.
 */
export async function rotateSigningKey(
  runtime: OAuthRuntime,
  input: { actorUserId: string; requestId: string; reason: "emergency" | "scheduled" }
): Promise<{ previousKid: string | null; currentKid: string }> {
  const before = await listSigningKeys(runtime);
  const previous = before.find(key => key.active) ?? null;
  // New key first: there is never a moment without a live key that would make Better Auth mint one.
  const currentKid = await createSigningKey(runtime.auth);
  const now = runtime.clock.now();
  // `before` only holds published keys: with an emergency, all of them go, the live ones included.
  const emergency = input.reason === "emergency";
  const ending = emergency ? before : before.filter(key => !key.expiresAt || key.expiresAt > now);
  for (const key of ending) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a handful of keys at most.
    await (emergency ? withdrawSigningKey : retireSigningKey)(runtime.db, key.kid, now);
  }
  await recordAudit(runtime.db, {
    action: "oauth.signing_key.rotated",
    outcome: "success",
    actor: { type: "user", userId: input.actorUserId },
    requestId: input.requestId,
    resourceType: "oauth_signing_key",
    resourceId: currentKid,
    metadata: {
      reason: input.reason,
      previousKid: previous?.kid ?? null,
      currentKid,
      withdrawnKeys: emergency ? ending.length : 0,
    },
  });
  runtime.verifier.invalidate();
  return { previousKid: previous?.kid ?? null, currentKid };
}
