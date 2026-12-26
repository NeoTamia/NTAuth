export type { App } from "./app";
import { assertKeyringCoversDatabase, runMigrations } from "@neotamia/ntauth-database";
import { createLogger } from "@neotamia/ntauth-observability";
import { assertSigningKeysDecryptable } from "./auth/better-auth";
import { EnvError, loadApiEnv } from "./env";
import { createRuntime, type Runtime } from "./runtime";

const logger = createLogger("api");
let runtime: Runtime | undefined;

try {
  const env = await loadApiEnv();
  logger.info("migrations.started");
  await runMigrations(env.databaseUrl);
  logger.info("migrations.completed");
  runtime = createRuntime(env, { logger });
  // SEC-15: refuse to serve with a keyring or a secret list that cannot read stored data.
  await assertKeyringCoversDatabase(runtime.connection.db, env.keyring.versions);
  await assertSigningKeysDecryptable(runtime.auth, runtime.connection.db);
  const { app } = runtime;
  // Elysia 2 compiles routes asynchronously and calls back only once the server is listening.
  app.listen({ hostname: env.host, port: env.port }, () =>
    logger.info("server.started", { host: env.host, port: env.port })
  );
} catch (error) {
  // Configuration and keyring messages name the variable, never a value: safe to log.
  logger.error("startup.failed", {
    errorType: error instanceof Error ? error.name : "UnknownError",
    reason:
      error instanceof EnvError ||
      (error instanceof Error && /DATA_ENCRYPTION_KEYS|BETTER_AUTH_SECRETS/.test(error.message))
        ? error.message
        : undefined,
  });
  await runtime?.close();
  process.exit(1);
}

let stopping = false;
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true;
  const deadline = setTimeout(() => process.exit(1), 25_000);
  deadline.unref();
  try {
    await runtime?.app.stop();
    await runtime?.close();
    logger.info("server.stopped");
  } catch {
    logger.error("shutdown.failed");
    process.exitCode = 1;
  } finally {
    clearTimeout(deadline);
  }
  // `bun --watch` keeps the process alive after its event loop drains.
  process.exit();
}

process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
