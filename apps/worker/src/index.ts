import { assertKeyringCoversDatabase, createDatabase, EMAIL_JOB_TYPE } from "@neotamia/ntauth-database";
import { createLogger, MetricsRegistry } from "@neotamia/ntauth-observability";
import { sql } from "drizzle-orm";
import { createEmailHandler } from "./email";
import { loadWorkerEnv } from "./env";
import { createSmtpMailer } from "./mailer";
import { reencryptBatch, runPurges } from "./maintenance";
import { createProcessor } from "./processor";
import { createJobQueue } from "./queue";

const logger = createLogger("worker");
const metrics = new MetricsRegistry();

let env;
try {
  env = await loadWorkerEnv();
} catch (error) {
  // Configuration messages name the variable, never its value.
  logger.error("startup.failed", { reason: error instanceof Error ? error.message : "invalid configuration" });
  process.exit(1);
}

const connection = createDatabase(env.databaseUrl, { max: 4 });
try {
  await assertKeyringCoversDatabase(connection.db, env.keyring.versions);
} catch (error) {
  logger.error("startup.failed", { reason: error instanceof Error ? error.message : "keyring check failed" });
  await connection.client.end({ timeout: 5 });
  process.exit(1);
}

const processor = createProcessor({
  queue: createJobQueue(connection.db, env.lockTimeoutMs),
  handlers: {
    [EMAIL_JOB_TYPE]: createEmailHandler({
      keyring: env.keyring,
      mailer: createSmtpMailer(env.smtp),
      messageIdDomain: "ntauth.neotamia.re",
    }),
  },
  workerId: `worker-${crypto.randomUUID()}`,
  pollIntervalMs: env.pollIntervalMs,
  logger,
  metrics,
});

const maintenance = async () => {
  try {
    const purged = await runPurges({ ...env, db: connection.db });
    const reencrypted = await reencryptBatch({ ...env, db: connection.db });
    // Field names avoid the logger's secret-key redaction (token, password).
    logger.info("maintenance.completed", {
      jobs: purged.jobs,
      contexts: purged.authorizationContexts,
      revocations: purged.tokenRevocations,
      verifications: purged.verifications,
      resets: purged.passwordResets,
      auditEvents: purged.auditEvents,
      reencrypted,
    });
  } catch {
    logger.error("maintenance.failed");
  }
};
const maintenanceTimer = setInterval(maintenance, 60 * 60 * 1000);
maintenanceTimer.unref();
void maintenance();

const abort = new AbortController();
const loop = processor.run(abort.signal);

const server = Bun.serve({
  hostname: env.host,
  port: env.port,
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/health") return Response.json({ status: "ok", state: processor.state() });
    if (path === "/ready") {
      const database = await connection.db
        .execute(sql`select 1`)
        .then(() => true)
        .catch(() => false);
      const ready = database && processor.state() === "running";
      return Response.json(
        { status: ready ? "ready" : "not_ready", database, state: processor.state() },
        { status: ready ? 200 : 503 }
      );
    }
    if (path === "/metrics")
      return new Response(metrics.render(), { headers: { "content-type": "text/plain; version=0.0.4" } });
    return new Response("Not found", { status: 404 });
  },
});
logger.info("server.started", { host: server.hostname, port: server.port });

let stopping = false;
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true;
  clearInterval(maintenanceTimer);
  abort.abort();
  await loop;
  await server.stop(true);
  await connection.client.end({ timeout: 5 });
  logger.info("server.stopped");
  process.exit();
}
process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
