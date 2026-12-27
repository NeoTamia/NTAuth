// `bun run test:chaos` (SEC-28): runs apps/api/tests/chaos against a PostgreSQL and a Redis of their
// own, in the Compose project `ntauth-chaos` (ports 55732 and 56579 on 127.0.0.1), because the
// tests stop and restart those containers. The project and its volumes are removed at the end.
const project = process.env.CHAOS_COMPOSE_PROJECT ?? "ntauth-chaos";
const postgresPort = process.env.CHAOS_POSTGRES_PORT ?? "55732";
const redisPort = process.env.CHAOS_REDIS_PORT ?? "56579";
const compose = ["docker", "compose", "-p", project, "-f", "compose.yaml"];
const composeEnv = { ...process.env, POSTGRES_HOST_PORT: postgresPort, REDIS_HOST_PORT: redisPort };

function run(command: string[], env: Record<string, string | undefined> = composeEnv, cwd = "."): number {
  const result = Bun.spawnSync(command, { env, cwd, stdout: "inherit", stderr: "inherit" });
  return result.exitCode ?? 1;
}

let exitCode = 1;
try {
  if (run([...compose, "up", "-d", "--wait", "postgres", "redis"]) !== 0) throw new Error("compose up failed");
  exitCode = run(
    ["bun", "test", "--timeout", "90000", "tests/chaos"],
    {
      ...process.env,
      TEST_DATABASE_URL: `postgres://ntauth:ntauth@127.0.0.1:${postgresPort}/ntauth_test`,
      TEST_REDIS_URL: `redis://127.0.0.1:${redisPort}/1`,
      CHAOS_COMPOSE_PROJECT: project,
    },
    "apps/api"
  );
} finally {
  run([...compose, "down", "--volumes", "--remove-orphans"]);
}
process.exit(exitCode);
