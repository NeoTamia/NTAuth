import type { Logger, MetricsRegistry } from "@neotamia/ntauth-observability";
import { JobFailure } from "./email";
import type { ClaimedJob, JobQueue } from "./queue";

export type JobHandler = (job: ClaimedJob) => Promise<void>;
export type ProcessorState = "starting" | "running" | "stopping" | "stopped";

function waitOrAbort(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise(resolve => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(resolve, milliseconds);
    signal.addEventListener("abort", () => (clearTimeout(timer), resolve()), { once: true });
  });
}

export function createProcessor(options: {
  queue: JobQueue;
  handlers: Readonly<Record<string, JobHandler>>;
  workerId: string;
  pollIntervalMs: number;
  logger: Logger;
  metrics: MetricsRegistry;
}) {
  let state: ProcessorState = "starting";

  async function runOnce(): Promise<boolean> {
    const job = await options.queue.claim(options.workerId);
    if (!job) return false;
    const started = performance.now();
    let outcome: "completed" | "retry" | "failed" = "completed";
    try {
      const handler = options.handlers[job.type];
      if (!handler) throw new JobFailure("UNSUPPORTED_JOB_TYPE", true);
      await handler(job);
      await options.queue.complete(job, options.workerId);
    } catch (error) {
      const failure = error instanceof JobFailure ? error : new JobFailure("HANDLER_FAILED", false);
      outcome = await options.queue.retry(job, options.workerId, failure.code, failure.permanent);
      options.logger[outcome === "failed" ? "error" : "warn"](
        outcome === "failed" ? "job.failed" : "job.retry_scheduled",
        {
          jobId: job.id,
          type: job.type,
          attempts: job.attempts,
          errorCode: failure.code,
        }
      );
    }
    options.metrics.increment("ntauth_worker_jobs_total", "Processed worker jobs", { type: job.type, outcome });
    options.metrics.observe(
      "ntauth_worker_job_duration_seconds",
      "Job processing latency",
      (performance.now() - started) / 1000,
      {
        type: job.type,
      }
    );
    if (outcome === "completed")
      options.logger.info("job.completed", { jobId: job.id, type: job.type, attempts: job.attempts });
    return true;
  }

  async function run(signal: AbortSignal): Promise<void> {
    state = "running";
    while (!signal.aborted) {
      let processed = false;
      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one worker claims jobs one at a time.
        processed = await runOnce();
      } catch {
        options.logger.error("worker.poll_failed");
      }
      // oxlint-disable-next-line eslint/no-await-in-loop -- polling pauses the sequential loop.
      if (!processed) await waitOrAbort(options.pollIntervalMs, signal);
    }
    state = "stopped";
  }

  return { runOnce, run, state: () => state };
}
