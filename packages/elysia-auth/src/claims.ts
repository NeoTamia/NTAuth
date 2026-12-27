import { NTAuthError } from "./errors";
import type { ResolvedNTAuthOptions } from "./options";
import type { NTAuthAccessTokenClaims } from "./types";

/**
 * Claim set of `AccessTokenClaimsSchema`, plus the registered `nbf` that jose checks when present.
 * Every claim is required except `sid`, absent from a token refreshed through `offline_access` after
 * the NTAuth session ended.
 */
export const ACCESS_TOKEN_CLAIM_KEYS = Object.freeze([
  "iss",
  "sub",
  "aud",
  "azp",
  "client_id",
  "exp",
  "iat",
  "jti",
  "sid",
  "organization_id",
  "service",
  "scope",
] as const);
const OPTIONAL_CLAIM_KEYS = Object.freeze(["nbf"] as const);
const KNOWN_CLAIMS = new Set<string>([...ACCESS_TOKEN_CLAIM_KEYS, ...OPTIONAL_CLAIM_KEYS]);
const REQUIRED_CLAIM_KEYS = ACCESS_TOKEN_CLAIM_KEYS.filter(key => key !== "sid");

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const MAX_AUDIENCES = 8;

function invalid(reason: string): NTAuthError {
  return new NTAuthError("INVALID_TOKEN", { cause: new Error(`access token ${reason}`) });
}

function isNonEmptyString(value: unknown, maximum = 2048): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maximum;
}

function audienceList(value: unknown): string[] | undefined {
  if (isNonEmptyString(value)) return [value];
  if (
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= MAX_AUDIENCES &&
    value.every(entry => isNonEmptyString(entry))
  ) {
    return value as string[];
  }
  return undefined;
}

/** Space-separated scope tokens (RFC 6749 3.3); undefined when the claim is malformed. */
export function parseScope(value: unknown): string[] | undefined {
  if (typeof value !== "string") return undefined;
  if (value === "") return [];
  const scopes = value.split(" ");
  return scopes.every(scope => SCOPE_TOKEN.test(scope)) ? scopes : undefined;
}

/**
 * Strict claim checks after jose verified the signature, `typ`, `iss`, `aud` and the dates: every
 * claim of the contract present (`sid` optional) and typed, no unknown claim (`policies_etag` included, SEC-19),
 * `service` equal to the configured service, `organization_id` a UUID.
 */
export function parseAccessTokenClaims(
  payload: Record<string, unknown>,
  options: Pick<ResolvedNTAuthOptions, "issuer" | "audience" | "service" | "clockToleranceSeconds">,
  nowSeconds: number
): { claims: NTAuthAccessTokenClaims; scopes: string[] } {
  for (const key of Object.keys(payload)) if (!KNOWN_CLAIMS.has(key)) throw invalid(`has an unknown claim`);
  for (const key of REQUIRED_CLAIM_KEYS) if (!Object.hasOwn(payload, key)) throw invalid(`lacks ${key}`);
  const { iss, sub, aud, azp, client_id, exp, iat, nbf, jti, sid, organization_id, service, scope } = payload;
  if (iss !== options.issuer) throw invalid("has another issuer");
  if (typeof sub !== "string" || !USER_ID_PATTERN.test(sub)) throw invalid("has an invalid sub");
  const audiences = audienceList(aud);
  if (!audiences?.includes(options.audience)) throw invalid("is not for this audience");
  if (!isNonEmptyString(azp) || !isNonEmptyString(client_id) || (sid !== undefined && !isNonEmptyString(sid))) {
    throw invalid("has an invalid client or session claim");
  }
  if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat) || (nbf !== undefined && !Number.isSafeInteger(nbf))) {
    throw invalid("has invalid dates");
  }
  if ((iat as number) > nowSeconds + options.clockToleranceSeconds) throw invalid("is issued in the future");
  if ((exp as number) <= (iat as number)) throw invalid("expires before it is issued");
  if (typeof jti !== "string" || jti.length < 16 || jti.length > 128) throw invalid("has an invalid jti");
  if (typeof organization_id !== "string" || !UUID_PATTERN.test(organization_id)) {
    throw invalid("has an invalid organization_id");
  }
  if (service !== options.service) throw invalid("is for another service");
  const scopes = parseScope(scope);
  if (!scopes) throw invalid("has an invalid scope");
  // Every member was checked above; the cast only restates that for the type system.
  return { claims: payload as unknown as NTAuthAccessTokenClaims, scopes };
}

/** Throws `INSUFFICIENT_SCOPE` naming the missing scopes (RFC 6750 3.1). */
export function assertScopes(granted: readonly string[], required: readonly string[]): void {
  const grantedScopes = new Set(granted);
  const missing = required.filter(scope => !grantedScopes.has(scope));
  if (missing.length > 0) throw new NTAuthError("INSUFFICIENT_SCOPE", { scopes: required });
}
