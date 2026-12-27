import type { JSONWebKeySet } from "jose";
import { NTAuthConfigurationError } from "./errors";

export type NTAuthFetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface NTAuthOptions {
  /** NTAuth origin without a path, e.g. "https://auth.neotamia.re". Only used to build URLs. */
  baseUrl: string;
  /** Exact expected `iss`. Default: `${baseUrl}/api/auth`. Never used to build a URL. */
  issuer?: string;
  /** Default: `${baseUrl}/api/auth/jwks`. */
  jwksUri?: string;
  /** Default: `${baseUrl}/api/v1/iam/effective-policies`. */
  effectivePoliciesUrl?: string;
  /** Registered audience of the service, e.g. "urn:neotamia:service:ntscout". Must be one of `aud`. */
  audience: string;
  /** IAM service key, e.g. "ntscout"; must equal the `service` claim. */
  service: string;
  /**
   * Value of the `service.environment` condition variable. Required when `NODE_ENV` is
   * `production`: without it, a `Deny` conditioned on `service.environment` always applies and an
   * `Allow` conditioned on it never does (fail-closed evaluation, V2-17).
   */
  environment?: string;
  /** Every scope listed here must be granted to the token. */
  requiredScopes?: readonly string[];
  /** TTL of the local effective-policies cache. Default 5 000 ms, at most 30 000. */
  policyCacheTtlMs?: number;
  /** Clock tolerance for `exp`, `nbf` and `iat`. Default 5 s, at most 60. */
  clockToleranceSeconds?: number;
  /** Timeout of every call to NTAuth (JWKS and effective policies). Default 2 000 ms. */
  timeoutMs?: number;
  /** Tests: static JWKS instead of the remote one. */
  jwks?: JSONWebKeySet;
  /** Tests: fetch used for the JWKS and effective-policies calls. */
  fetch?: NTAuthFetch;
}

export interface ResolvedNTAuthOptions {
  issuer: string;
  jwksUri: URL;
  effectivePoliciesUrl: URL;
  audience: string;
  service: string;
  environment: string | undefined;
  requiredScopes: readonly string[];
  policyCacheTtlMs: number;
  clockToleranceSeconds: number;
  timeoutMs: number;
  jwks: JSONWebKeySet | undefined;
  fetch: NTAuthFetch;
}

export const DEFAULT_POLICY_CACHE_TTL_MS = 5_000;
export const MAX_POLICY_CACHE_TTL_MS = 30_000;
export const DEFAULT_CLOCK_TOLERANCE_SECONDS = 5;
export const MAX_CLOCK_TOLERANCE_SECONDS = 60;
export const DEFAULT_TIMEOUT_MS = 2_000;
export const MAX_TIMEOUT_MS = 30_000;

const SERVICE_KEY = /^[a-z][a-z0-9-]{0,62}$/;
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

function isLoopback(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "[::1]" ||
    /^127(?:\.\d{1,3}){3}$/.test(hostname)
  );
}

/**
 * The effective-policies call carries the user's bearer token, so every NTAuth URL must be HTTPS;
 * plain HTTP is only accepted on loopback hosts (local development and tests).
 */
function ntauthUrl(name: string, value: unknown, { pathAllowed }: { pathAllowed: boolean }): URL {
  if (typeof value !== "string" || value.length === 0) throw new NTAuthConfigurationError(`${name} is required`);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new NTAuthConfigurationError(`${name} must be an absolute URL`);
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url.hostname))) {
    throw new NTAuthConfigurationError(`${name} must use https (http is only allowed on loopback hosts)`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new NTAuthConfigurationError(`${name} must not contain credentials, a query or a fragment`);
  }
  if (!pathAllowed && url.pathname !== "/") {
    throw new NTAuthConfigurationError(`${name} must be an origin without a path (the issuer is a separate option)`);
  }
  return url;
}

function boundedInteger(name: string, value: unknown, fallback: number, minimum: number, maximum: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new NTAuthConfigurationError(`${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function nonEmptyString(name: string, value: unknown, maximum: number): string {
  if (typeof value !== "string" || value.trim().length === 0 || value !== value.trim() || value.length > maximum) {
    throw new NTAuthConfigurationError(`${name} must be a non-empty string without surrounding spaces`);
  }
  return value;
}

/**
 * The effective policies are per user and only reach the plugin with a request, so the plugin cannot
 * tell at startup whether the service's policies use `service.environment`. In production it
 * therefore requires the option (NTAUTH-141); elsewhere the policy loader warns when it sees such a
 * condition without it.
 */
function environmentOption(value: unknown): string | undefined {
  if (value !== undefined) return nonEmptyString("environment", value, 128);
  if (process.env.NODE_ENV === "production") {
    throw new NTAuthConfigurationError(
      "environment is required in production: without it, a Deny conditioned on service.environment always applies"
    );
  }
  return undefined;
}

/** Validates the options once, at construction, so a misconfigured service fails at startup. */
export function resolveOptions(options: NTAuthOptions): ResolvedNTAuthOptions {
  if (typeof options !== "object" || options === null) throw new NTAuthConfigurationError("options are required");
  const origin = ntauthUrl("baseUrl", options.baseUrl, { pathAllowed: false }).origin;
  const issuer = options.issuer === undefined ? `${origin}/api/auth` : nonEmptyString("issuer", options.issuer, 2048);
  const service = nonEmptyString("service", options.service, 63);
  if (!SERVICE_KEY.test(service)) throw new NTAuthConfigurationError("service must be an IAM service key");
  const requiredScopes = options.requiredScopes ?? [];
  if (
    !Array.isArray(requiredScopes) ||
    !requiredScopes.every(scope => typeof scope === "string" && SCOPE_TOKEN.test(scope))
  ) {
    throw new NTAuthConfigurationError("requiredScopes must be a list of OAuth scope tokens");
  }
  if (options.fetch !== undefined && typeof options.fetch !== "function") {
    throw new NTAuthConfigurationError("fetch must be a function");
  }
  if (options.jwks !== undefined && !Array.isArray(options.jwks?.keys)) {
    throw new NTAuthConfigurationError("jwks must be a JSON Web Key Set");
  }
  const fetcher: NTAuthFetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  return {
    issuer,
    jwksUri: ntauthUrl("jwksUri", options.jwksUri ?? `${origin}/api/auth/jwks`, { pathAllowed: true }),
    effectivePoliciesUrl: ntauthUrl(
      "effectivePoliciesUrl",
      options.effectivePoliciesUrl ?? `${origin}/api/v1/iam/effective-policies`,
      { pathAllowed: true }
    ),
    audience: nonEmptyString("audience", options.audience, 2048),
    service,
    environment: environmentOption(options.environment),
    requiredScopes: Object.freeze([...new Set(requiredScopes)]),
    policyCacheTtlMs: boundedInteger(
      "policyCacheTtlMs",
      options.policyCacheTtlMs,
      DEFAULT_POLICY_CACHE_TTL_MS,
      0,
      MAX_POLICY_CACHE_TTL_MS
    ),
    clockToleranceSeconds: boundedInteger(
      "clockToleranceSeconds",
      options.clockToleranceSeconds,
      DEFAULT_CLOCK_TOLERANCE_SECONDS,
      0,
      MAX_CLOCK_TOLERANCE_SECONDS
    ),
    timeoutMs: boundedInteger("timeoutMs", options.timeoutMs, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS),
    jwks: options.jwks,
    fetch: fetcher,
  };
}
