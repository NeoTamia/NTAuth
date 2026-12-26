// oxlint-disable eslint/no-await-in-loop -- virtual users run their requests one after another on purpose.
// SEC-16 load test on the real paths: sign-in, authorize + token, refresh and effective policies
// (Redis hit and miss), closed loop, one throwaway account (and organization) per virtual user.
//
//   bun --env-file=.env tooling/load/run.ts [--vus 10,25,50] [--duration 15] [--pool 10] [--report <file>]
//
// It seeds TEST_DATABASE_URL (apps/api/tests/support/load-seed.ts), starts one API process on
// 127.0.0.1:58380 with the test Redis, measures each scenario at each level, prints a Markdown
// report and writes it to --report when given. Per-IP ceilings are raised for the run (every
// virtual user shares 127.0.0.1, like the NTScout BFF); per-subject limits stay on.
//
//   bun tooling/load/run.ts --target https://auth.example.com [--vus ...] [--duration ...] [--report ...]
//
// Measures a stack that is already running (compose.production.yaml behind its proxy) and starts no
// API. The issuer and public origin come from its discovery document. The seed empties and fills
// LOAD_DATABASE_URL, the stack's own database (its name must contain `test`), with the stack's
// keyrings LOAD_BETTER_AUTH_SECRETS_FILE and LOAD_DATA_ENCRYPTION_KEYS_FILE (the first signing key
// is encrypted with them); LOAD_REDIS_URL is the stack's Redis, for the cache misses. The stack raises its own per-IP ceilings (deploy/smoke/compose.load.yaml);
// NODE_EXTRA_CA_CERTS trusts a local CA. Never aim it at a database that holds real data.
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { loadavg, tmpdir } from "node:os";
import { join } from "node:path";
import { RedisClient } from "bun";

function option(name: string, fallback: string): string {
  const index = process.argv.indexOf(`--${name}`);
  return index > 0 ? (process.argv[index + 1] ?? fallback) : fallback;
}

const levels = option("vus", "10,25,50").split(",").map(Number);
const durationSeconds = Number(option("duration", "15"));
const pool = option("pool", "10");
const reportFile = process.argv.includes("--report") ? option("report", "") : "";
const port = Number(option("port", "58380"));
const target = option("target", "").replace(/\/+$/, "");
const redirectUri = "https://load.example.test/callback";
const databaseUrl = target ? process.env.LOAD_DATABASE_URL : process.env.TEST_DATABASE_URL;
const redisUrl = target ? process.env.LOAD_REDIS_URL : process.env.TEST_REDIS_URL;
if (!databaseUrl || !redisUrl) {
  throw new Error(
    target ? "LOAD_DATABASE_URL and LOAD_REDIS_URL are required" : "TEST_DATABASE_URL and TEST_REDIS_URL are required"
  );
}

/** Where requests go, and the public origin the API expects in `Origin` (they differ behind a proxy). */
async function endpoints(): Promise<{ base: string; publicOrigin: string; issuerPath: string }> {
  if (!target)
    return { base: `http://127.0.0.1:${port}`, publicOrigin: `http://127.0.0.1:${port}`, issuerPath: "/api/auth" };
  const response = await fetch(`${target}/.well-known/openid-configuration`);
  if (!response.ok) throw new Error(`discovery failed on ${target}: ${response.status}`);
  const issuer = new URL(((await response.json()) as { issuer: string }).issuer);
  return { base: target, publicOrigin: issuer.origin, issuerPath: issuer.pathname };
}
const { base, publicOrigin, issuerPath } = await endpoints();
const issuer = `${base}${issuerPath}`;

const THRESHOLDS_MS: Record<string, number> = { token: 300, "policies-hit": 50, "policies-miss": 150 };
const password = `Load-${randomBytes(12).toString("base64url")}`;
const scratch = mkdtempSync(join(tmpdir(), "ntauth-load-"));
const fixtureFile = join(scratch, "accounts.json");
const maxUsers = Math.max(...levels);
const key = () => randomBytes(32).toString("base64");
const huge = "1000000/60";
/** Target mode: the stack's keyrings, never the ones Bun may have loaded from a local `.env`. */
function stackKeyrings(): Record<string, string> {
  if (!target) return {};
  const secrets = process.env.LOAD_BETTER_AUTH_SECRETS_FILE;
  const keys = process.env.LOAD_DATA_ENCRYPTION_KEYS_FILE;
  if (!secrets || !keys)
    throw new Error("LOAD_BETTER_AUTH_SECRETS_FILE and LOAD_DATA_ENCRYPTION_KEYS_FILE are required");
  // Empty, so that the seed reads the files and its own `.env` loading does not fill them in.
  return {
    BETTER_AUTH_SECRETS: "",
    BETTER_AUTH_SECRETS_FILE: secrets,
    DATA_ENCRYPTION_KEYS: "",
    DATA_ENCRYPTION_KEYS_FILE: keys,
  };
}
const seedEnv = {
  ...process.env,
  ...stackKeyrings(),
  NODE_ENV: "test",
  AUTH_BASE_URL: `${publicOrigin}${issuerPath}`,
  TRUSTED_ORIGINS: publicOrigin,
  TEST_DATABASE_URL: databaseUrl,
  DATABASE_URL: databaseUrl,
  REDIS_URL: redisUrl,
  LOAD_USERS: String(maxUsers),
  LOAD_PASSWORD: password,
  LOAD_FIXTURE_FILE: fixtureFile,
  LOAD_REDIRECT_URI: redirectUri,
};
// Local mode only: the API process this script starts, with fresh keys.
const apiEnv = {
  ...seedEnv,
  API_HOST: "127.0.0.1",
  API_PORT: String(port),
  DATABASE_POOL_MAX: pool,
  BETTER_AUTH_SECRETS: `1:${key()}`,
  DATA_ENCRYPTION_KEYS: `v1:${key()}`,
  RATE_LIMIT_AUTH_SIGN_IN_IP: huge,
  RATE_LIMIT_OAUTH_AUTHORIZE_IP: huge,
  RATE_LIMIT_OAUTH_TOKEN_IP: huge,
  RATE_LIMIT_OAUTH_INTERACTION_IP: huge,
  // The sign-in scenario signs the same account in many times a minute on purpose.
  RATE_LIMIT_AUTH_SIGN_IN: huge,
  RATE_LIMIT_AUTH_SIGN_IN_LOCKOUT: huge,
};

interface Account {
  email: string;
  userId: string;
  organizationId: string;
}

interface VirtualUser extends Account {
  cookie: string;
  accessToken: string;
  refreshToken: string;
}

interface Sample {
  ms: number;
  status: number;
}

async function timed(work: () => Promise<Response>): Promise<{ response: Response; sample: Sample }> {
  const startedAt = performance.now();
  const response = await work();
  const ms = performance.now() - startedAt;
  return { response, sample: { ms, status: response.status } };
}

function cookiesOf(response: Response): string {
  return response.headers
    .getSetCookie()
    .map(cookie => cookie.split(";")[0])
    .join("; ");
}

async function signIn(account: Account): Promise<Response> {
  return fetch(`${issuer}/sign-in/email`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: publicOrigin },
    body: JSON.stringify({ email: account.email, password }),
  });
}

async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomBytes(48).toString("base64url");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: Buffer.from(digest).toString("base64url") };
}

async function authorizeUrl(): Promise<{ url: string; verifier: string }> {
  const { verifier, challenge } = await pkce();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: "ntscout",
    redirect_uri: redirectUri,
    scope: "openid profile email offline_access ntscout:access",
    resource: "urn:neotamia:service:ntscout",
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: randomBytes(16).toString("base64url"),
    nonce: randomBytes(16).toString("base64url"),
  });
  return { url: `${issuer}/oauth2/authorize?${query}`, verifier };
}

function codeOf(location: string): string | undefined {
  return location.startsWith(redirectUri) ? (new URL(location).searchParams.get("code") ?? undefined) : undefined;
}

async function exchange(code: string, verifier: string): Promise<Response> {
  return fetch(`${issuer}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: "ntscout",
      code_verifier: verifier,
    }),
  });
}

/** First authorization of a user: the single organization is selected (D10), consent is given once. */
async function prepare(account: Account): Promise<VirtualUser> {
  const signedIn = await signIn(account);
  if (signedIn.status !== 200) throw new Error(`sign-in failed: ${signedIn.status}`);
  const cookie = cookiesOf(signedIn);
  const { url, verifier } = await authorizeUrl();
  let response = await fetch(url, { headers: { cookie }, redirect: "manual" });
  let location = response.headers.get("location") ?? "";
  if (new URL(location, publicOrigin).pathname === "/consent") {
    response = await fetch(`${issuer}/oauth2/consent`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: publicOrigin, cookie },
      body: JSON.stringify({ accept: true, oauth_query: new URL(location, publicOrigin).search.slice(1) }),
      redirect: "manual",
    });
    location = response.headers.get("location") ?? ((await response.json()) as { url?: string }).url ?? "";
  }
  const code = codeOf(location);
  if (!code) throw new Error(`no code for ${account.email}: ${location.slice(0, 80)}`);
  const exchanged = await exchange(code, verifier);
  if (exchanged.status !== 200) throw new Error(`token exchange failed: ${exchanged.status} ${await exchanged.text()}`);
  const tokens = (await exchanged.json()) as { access_token: string; refresh_token: string };
  return { ...account, cookie, accessToken: tokens.access_token, refreshToken: tokens.refresh_token };
}

type Scenario = (user: VirtualUser, redis: RedisClient) => Promise<Record<string, Sample>>;

const SCENARIOS: Record<string, Scenario> = {
  "sign-in": async user => {
    const { response, sample } = await timed(() => signIn(user));
    await response.arrayBuffer();
    return { "sign-in": sample };
  },
  "authorize+token": async user => {
    const { url, verifier } = await authorizeUrl();
    const authorize = await timed(() => fetch(url, { headers: { cookie: user.cookie }, redirect: "manual" }));
    const code = codeOf(authorize.response.headers.get("location") ?? "");
    await authorize.response.arrayBuffer();
    if (!code) return { authorize: { ...authorize.sample, status: 599 } };
    const token = await timed(() => exchange(code, verifier));
    const body = (await token.response.json()) as { access_token?: string; refresh_token?: string };
    if (body.access_token && body.refresh_token) {
      user.accessToken = body.access_token;
      user.refreshToken = body.refresh_token;
    }
    return { authorize: authorize.sample, token: token.sample };
  },
  refresh: async user => {
    const { response, sample } = await timed(() =>
      fetch(`${issuer}/oauth2/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: user.refreshToken,
          client_id: "ntscout",
        }),
      })
    );
    const body = (await response.json()) as { access_token?: string; refresh_token?: string };
    if (body.access_token && body.refresh_token) {
      user.accessToken = body.access_token;
      user.refreshToken = body.refresh_token;
    }
    return { refresh: sample };
  },
  "policies-hit": async user => {
    const { response, sample } = await timed(() => policies(user));
    await response.arrayBuffer();
    return { "policies-hit": sample };
  },
  "policies-miss": async (user, redis) => {
    // A new generation of the user's organization: the next read resolves from PostgreSQL.
    await redis.send("INCR", [`ntauth:iam:gen:org:${user.organizationId}`]);
    const { response, sample } = await timed(() => policies(user));
    await response.arrayBuffer();
    return { "policies-miss": sample };
  },
};

function policies(user: VirtualUser): Promise<Response> {
  return fetch(`${base}/api/v1/iam/effective-policies?organization_id=${user.organizationId}&service=ntscout`, {
    headers: { authorization: `Bearer ${user.accessToken}` },
  });
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return Number.NaN;
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? Number.NaN;
}

interface Row {
  scenario: string;
  metric: string;
  vus: number;
  count: number;
  rps: number;
  p50: number;
  p95: number;
  p99: number;
  errors: number;
  limited: number;
}

async function runLevel(name: string, scenario: Scenario, users: VirtualUser[], redis: RedisClient): Promise<Row[]> {
  const samples = new Map<string, Sample[]>();
  const deadline = performance.now() + durationSeconds * 1000;
  await Promise.all(
    users.map(async user => {
      while (performance.now() < deadline) {
        const result = await scenario(user, redis).catch(() => ({ [name]: { ms: 0, status: 598 } }));
        for (const [metric, sample] of Object.entries(result)) {
          (samples.get(metric) ?? samples.set(metric, []).get(metric))?.push(sample);
        }
      }
    })
  );
  return [...samples].map(([metric, list]) => {
    const ok = list.filter(sample => sample.status >= 200 && sample.status < 400).map(sample => sample.ms);
    ok.sort((a, b) => a - b);
    return {
      scenario: name,
      metric,
      vus: users.length,
      count: list.length,
      rps: list.length / durationSeconds,
      p50: percentile(ok, 50),
      p95: percentile(ok, 95),
      p99: percentile(ok, 99),
      errors: list.filter(sample => sample.status >= 400 && sample.status !== 429).length,
      limited: list.filter(sample => sample.status === 429).length,
    };
  });
}

/** 1, 5 and 15 minute load averages of the load generator's host, at the end of the run. */
function loadAverage(): string {
  return loadavg()
    .map(value => value.toFixed(2))
    .join(", ");
}

function git(...args: string[]): string {
  return Bun.spawnSync(["git", ...args])
    .stdout.toString()
    .trim();
}

const seed = Bun.spawnSync(["bun", "apps/api/tests/support/load-seed.ts"], {
  env: target ? seedEnv : apiEnv,
  stdout: "inherit",
  stderr: "inherit",
});
if (seed.exitCode !== 0) throw new Error("load seed failed");
const accounts = (await Bun.file(fixtureFile).json()) as Account[];
rmSync(scratch, { recursive: true, force: true });

const api = target
  ? undefined
  : Bun.spawn(["bun", "apps/api/src/index.ts"], { env: apiEnv, stdout: "ignore", stderr: "inherit" });
const rows: Row[] = [];
try {
  // A target stack is already up (its discovery answered); /ready is not public behind the proxy.
  const readinessAttempts = api ? 120 : 0;
  for (let attempt = 0; attempt < readinessAttempts; attempt += 1) {
    if (
      await fetch(`${base}/ready`).then(
        response => response.ok,
        () => false
      )
    )
      break;
    await Bun.sleep(250);
  }
  const redis = new RedisClient(redisUrl);
  await redis.connect();
  const users: VirtualUser[] = [];
  for (const account of accounts) users.push(await prepare(account));
  for (const level of levels) {
    for (const [name, scenario] of Object.entries(SCENARIOS)) {
      // Warm the effective-policies cache of every user before measuring hits.
      if (name === "policies-hit") await Promise.all(users.slice(0, level).map(user => policies(user)));
      rows.push(...(await runLevel(name, scenario, users.slice(0, level), redis)));
    }
  }
  redis.close();
} finally {
  api?.kill();
  await api?.exited;
}

const format = (value: number) => (Number.isFinite(value) ? value.toFixed(1) : "n/a");
const lines = [
  `| Scenario | Measure | VUs | Requests | Req/s | p50 ms | p95 ms | p99 ms | Errors | 429 | Threshold p95 |`,
  `| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |`,
  ...rows.map(row => {
    const threshold = THRESHOLDS_MS[row.metric];
    const verdict = threshold === undefined ? "" : `${row.p95 < threshold ? "ok" : "FAIL"} (< ${threshold})`;
    return `| ${row.scenario} | ${row.metric} | ${row.vus} | ${row.count} | ${format(row.rps)} | ${format(row.p50)} | ${format(row.p95)} | ${format(row.p99)} | ${row.errors} | ${row.limited} | ${verdict} |`;
  }),
];
const total = rows.reduce((sum, row) => sum + row.count, 0);
const errors = rows.reduce((sum, row) => sum + row.errors, 0);
const failed = rows.some(
  row => THRESHOLDS_MS[row.metric] !== undefined && !(row.p95 < (THRESHOLDS_MS[row.metric] ?? 0))
);
const errorRate = total === 0 ? 0 : errors / total;
const summary = [
  `Commit: ${git("rev-parse", "--short", "HEAD")}${git("status", "--porcelain") ? " (with local changes)" : ""}`,
  target
    ? `Command: bun tooling/load/run.ts --target ${target} --vus ${levels.join(",")} --duration ${durationSeconds}`
    : `Command: bun --env-file=.env tooling/load/run.ts --vus ${levels.join(",")} --duration ${durationSeconds} --pool ${pool}`,
  target
    ? `Target: ${target} (issuer ${publicOrigin}${issuerPath}); pool set by the stack; ${durationSeconds} s per scenario and level`
    : `Pool: DATABASE_POOL_MAX=${pool}; ${durationSeconds} s per scenario and level`,
  `Load generator: ${navigator.hardwareConcurrency} logical CPUs; load average ${loadAverage()} (1, 5, 15 min) at the end of the run`,
  `Error rate (excluding 429): ${(errorRate * 100).toFixed(3)} % (threshold 0.1 %)`,
  `Verdict: ${failed || errorRate >= 0.001 ? "FAIL" : "PASS"}`,
];
const report = [...summary.map(line => `- ${line}`), "", ...lines, ""].join("\n");
console.info(report);
if (reportFile) await Bun.write(reportFile, report);
process.exit(failed || errorRate >= 0.001 ? 1 : 0);
