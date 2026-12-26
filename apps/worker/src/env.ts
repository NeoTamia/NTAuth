// Worker settings (spec 2.5), validated before the loop starts. Secrets accept `NAME_FILE`.
import { createKeyring, type Keyring } from "@neotamia/ntauth-database";

export interface WorkerEnv {
  host: string;
  port: number;
  databaseUrl: string;
  keyring: Keyring;
  smtp: SmtpSettings;
  pollIntervalMs: number;
  lockTimeoutMs: number;
  jobRetentionDays: number;
  auditRetentionDays: number;
}

export interface SmtpSettings {
  host: string;
  port: number;
  /** Implicit TLS from the first byte (port 465). Otherwise STARTTLS is required. */
  secure: boolean;
  /**
   * Plain SMTP accepted (V2-02): only for the local Mailpit of development and tests, set with
   * `SMTP_ALLOW_INSECURE=true` and refused under `NODE_ENV=production`.
   */
  allowInsecure: boolean;
  user?: string;
  password?: string;
  from: string;
}

type Source = Record<string, string | undefined>;

function flag(value: string | undefined, name: string): boolean {
  if (value === undefined || value === "" || value === "false") return false;
  if (value === "true") return true;
  throw new Error(`${name} must be true or false`);
}

async function readSecret(source: Source, name: string): Promise<string | undefined> {
  if (source[name]) return source[name];
  const file = source[`${name}_FILE`];
  if (!file) return undefined;
  try {
    return (await Bun.file(file).text()).trim();
  } catch {
    throw new Error(`${name}_FILE cannot be read`);
  }
}

function integer(value: string | undefined, name: string, fallback: number, min: number, max: number): number {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) throw new Error(`${name} is invalid`);
  return parsed;
}

export async function loadWorkerEnv(source: Source = process.env): Promise<WorkerEnv> {
  const databaseUrl = await readSecret(source, "DATABASE_URL");
  if (!databaseUrl || !/^postgres(ql)?:\/\/[^/]+\/.+/.test(databaseUrl)) {
    throw new Error("DATABASE_URL or DATABASE_URL_FILE must be a PostgreSQL URL with a database name");
  }
  const keys = await readSecret(source, "DATA_ENCRYPTION_KEYS");
  if (!keys) throw new Error("DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEYS_FILE is required");
  const keyring = createKeyring(keys);
  const smtpHost = source.SMTP_HOST;
  const from = source.SMTP_FROM;
  if (!smtpHost || !from) throw new Error("SMTP_HOST and SMTP_FROM are required");
  const user = source.SMTP_USER || undefined;
  const password = await readSecret(source, "SMTP_PASSWORD");
  const allowInsecure = flag(source.SMTP_ALLOW_INSECURE, "SMTP_ALLOW_INSECURE");
  if (allowInsecure && source.NODE_ENV === "production") {
    throw new Error("SMTP_ALLOW_INSECURE is refused in production: use SMTP_SECURE=true or STARTTLS");
  }
  const nook = source.NOOK_URL ? source : {};
  return {
    host: nook.HOST ?? source.WORKER_HOST ?? "0.0.0.0",
    port: integer(nook.PORT ?? source.WORKER_PORT, "WORKER_PORT", 8081, 1, 65_535),
    databaseUrl,
    keyring,
    smtp: {
      host: smtpHost,
      port: integer(source.SMTP_PORT, "SMTP_PORT", 587, 1, 65_535),
      secure: flag(source.SMTP_SECURE, "SMTP_SECURE"),
      allowInsecure,
      ...(user ? { user } : {}),
      ...(password ? { password } : {}),
      from,
    },
    pollIntervalMs: integer(source.OUTBOX_POLL_INTERVAL_MS, "OUTBOX_POLL_INTERVAL_MS", 1_000, 50, 60_000),
    lockTimeoutMs: integer(source.JOB_LOCK_TIMEOUT_MS, "JOB_LOCK_TIMEOUT_MS", 60_000, 1_000, 3_600_000),
    jobRetentionDays: integer(source.JOB_RETENTION_DAYS, "JOB_RETENTION_DAYS", 30, 1, 3_650),
    auditRetentionDays: integer(source.AUDIT_RETENTION_DAYS, "AUDIT_RETENTION_DAYS", 365, 1, 3_650),
  };
}
