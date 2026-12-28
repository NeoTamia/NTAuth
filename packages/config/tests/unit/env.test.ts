import { describe, expect, test } from "bun:test";

import {
  materializeSecretFiles,
  EnvironmentValidationError,
  parseApiEnvironment,
  parseBootstrapAdminEnvironment,
  parseDatabaseEnvironment,
  parseNtscoutSeedEnvironment,
  parsePublicWebEnvironment,
  parseWorkerEnvironment,
} from "@/env";

const sharedEnvironment = {
  NODE_ENV: "test",
  DATABASE_URL: "postgres://ntauth:ntauth@localhost:5432/ntauth",
  REDIS_URL: "redis://localhost:6379",
};

describe("runtime environment validation", () => {
  test("prefers the file reference over an injected secret", async () => {
    // _FILE takes precedence: a rotated secret file must not be silently
    // overridden by a stale plaintext env var.
    const environment = await materializeSecretFiles(
      { BETTER_AUTH_SECRET: "injected", BETTER_AUTH_SECRET_FILE: "/not/read" },
      ["BETTER_AUTH_SECRET"],
    ).catch(() => null);

    // The file read fails (path does not exist), proving _FILE was preferred.
    expect(environment).toBeNull();
  });

  test("falls back to the injected secret when no file reference is set", async () => {
    const environment = await materializeSecretFiles({ BETTER_AUTH_SECRET: "injected" }, [
      "BETTER_AUTH_SECRET",
    ]);

    expect(environment.BETTER_AUTH_SECRET).toBe("injected");
  });

  test("parses and coerces API values", () => {
    const environment = parseApiEnvironment({
      ...sharedEnvironment,
      API_HOST: "0.0.0.0",
      API_PORT: "3001",
      AUTH_BASE_URL: "http://localhost:3001/api/auth",
      BETTER_AUTH_SECRET: "a-valid-test-secret-with-32-characters",
      CORS_ORIGINS: "http://localhost:3000, https://auth.example.com",
    });

    expect(environment.API_PORT).toBe(3001);
    expect(environment.RATE_LIMIT_ENABLED).toBe(true);
    expect(environment.RATE_LIMIT_LOGIN_MAX).toBe(10);
    expect(environment.RATE_LIMIT_LOCKOUT_SECONDS).toBe(900);
    expect(environment.TRUSTED_PROXY_CIDRS).toEqual([]);
    expect(environment.CORS_ORIGINS).toEqual(["http://localhost:3000", "https://auth.example.com"]);
  });

  test("keeps server variables out of the public web environment", () => {
    const environment = parsePublicWebEnvironment({
      NUXT_PUBLIC_API_BASE_URL: "https://auth.example.com",
      BETTER_AUTH_SECRET: "must-never-be-exposed",
    });

    expect(environment).toEqual({ NUXT_PUBLIC_API_BASE_URL: "https://auth.example.com" });
    expect(environment).not.toHaveProperty("BETTER_AUTH_SECRET");
  });

  test("validates database tooling without requiring another service", () => {
    expect(parseDatabaseEnvironment({ DATABASE_URL: sharedEnvironment.DATABASE_URL })).toEqual({
      DATABASE_URL: sharedEnvironment.DATABASE_URL,
    });
  });

  test("requires explicit confirmation for a production administrator bootstrap", () => {
    const input = {
      DATABASE_URL: sharedEnvironment.DATABASE_URL,
      NODE_ENV: "production",
      NTAUTH_BOOTSTRAP_ADMIN_EMAIL: " Admin@Example.COM ",
      NTAUTH_BOOTSTRAP_ADMIN_PASSWORD: "a-local-password-with-12-characters",
    };

    expect(() => parseBootstrapAdminEnvironment(input)).toThrow(EnvironmentValidationError);
    expect(
      parseBootstrapAdminEnvironment({
        ...input,
        NTAUTH_BOOTSTRAP_CONFIRM: "create-first-platform-admin",
      }),
    ).toMatchObject({
      NTAUTH_BOOTSTRAP_ADMIN_EMAIL: "admin@example.com",
      NTAUTH_BOOTSTRAP_ADMIN_NAME: "NTAuth Administrator",
    });
  });

  test("normalizes optional SMTP credentials", () => {
    const environment = parseWorkerEnvironment({
      ...sharedEnvironment,
      EMAIL_OUTBOX_POLL_INTERVAL_MS: "1000",
      JOB_LOCK_TIMEOUT_MS: "30000",
      SMTP_FROM: "NTAuth <no-reply@example.com>",
      SMTP_HOST: "localhost",
      SMTP_PASSWORD: "",
      SMTP_PORT: "1025",
      SMTP_SECURE: "false",
      SMTP_USER: "",
      WORKER_HOST: "127.0.0.1",
      WORKER_PORT: "3002",
    });

    expect(environment.SMTP_PASSWORD).toBeUndefined();
    expect(environment.SMTP_SECURE).toBe(false);
    expect(environment.SMTP_USER).toBeUndefined();
  });

  test("validates exact NTScout redirect URIs per environment", () => {
    expect(
      parseNtscoutSeedEnvironment({
        NTSCOUT_ENVIRONMENT: "development",
        NTSCOUT_REDIRECT_URIS:
          "http://127.0.0.1:3003/auth/callback, https://preview.ntscout.example/auth/callback",
      }),
    ).toEqual({
      NTSCOUT_ENVIRONMENT: "development",
      NTSCOUT_REDIRECT_URIS: [
        "http://127.0.0.1:3003/auth/callback",
        "https://preview.ntscout.example/auth/callback",
      ],
    });

    for (const redirectUri of [
      "http://ntscout.example/auth/callback",
      "https://*.ntscout.example/auth/callback",
      "https://ntscout.example/auth/callback#fragment",
    ]) {
      expect(() =>
        parseNtscoutSeedEnvironment({
          NTSCOUT_ENVIRONMENT: "production",
          NTSCOUT_REDIRECT_URIS: redirectUri,
        }),
      ).toThrow(EnvironmentValidationError);
    }
  });

  test("reports invalid fields without leaking their values", () => {
    const secret = "short-secret";

    expect(() =>
      parseApiEnvironment({
        ...sharedEnvironment,
        API_HOST: "localhost",
        API_PORT: "invalid-port",
        AUTH_BASE_URL: "not-a-url",
        BETTER_AUTH_SECRET: secret,
        CORS_ORIGINS: "not-an-origin",
      }),
    ).toThrow(EnvironmentValidationError);

    try {
      parseApiEnvironment({ ...sharedEnvironment, BETTER_AUTH_SECRET: secret });
    } catch (error) {
      expect(String(error)).not.toContain(secret);
      expect(String(error)).toContain("BETTER_AUTH_SECRET");
    }
  });
});
