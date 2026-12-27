export type LogLevel = "debug" | "info" | "warn" | "error";
/** Only scalars: objects, arrays, URLs and error messages are where secrets hide. */
export type LogValue = string | number | boolean | null | undefined;
export type LogFields = Readonly<Record<string, LogValue>>;

export interface Logger {
  log(level: LogLevel, event: string, fields?: LogFields): void;
  debug(event: string, fields?: LogFields): void;
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
  /** Same sink and service, with fields added to every line (for example a request ID). */
  child(fields: LogFields): Logger;
}

export interface LoggerOptions {
  /** Receives one JSON line per event. Defaults to stdout, stderr for errors. */
  sink?: (line: string, level: LogLevel) => void;
  minLevel?: LogLevel;
  now?: () => Date;
}

const LEVELS: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };
// Keys whose value is never logged, whatever the caller passes (SEC-31).
// `errorCode` and `statusCode` stay readable: only a bare `code` (OAuth code, TOTP code) is secret.
const SECRET_KEY =
  /authorization|cookie|credential|password|passphrase|secret|token|signature|verifier|totp|^sig$|^code$|^otp$|api_?key/i;
// A scheme starts only where no scheme character precedes it, so each run of scheme characters is
// tried once: linear time on any input (CodeQL js/polynomial-redos). A run may start with digits or
// `+.-`, as in `1http://`, which the scheme rule rejects but which must still be redacted.
const URI_CREDENTIALS = /(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi;
const EVENT_NAME = /^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*$/;
const MAX_STRING = 256;

/** Keeps a field only if it is a safe scalar; redacts secret-looking keys and URL credentials. */
export function sanitizeLogField(key: string, value: LogValue): LogValue {
  if (value === undefined) return undefined;
  if (SECRET_KEY.test(key)) return "[REDACTED]";
  if (value !== null && typeof value === "object") return undefined;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value !== "string") return value;
  const cleaned = value.replace(URI_CREDENTIALS, "$1[REDACTED]@");
  return cleaned.length > MAX_STRING ? `${cleaned.slice(0, MAX_STRING)}...` : cleaned;
}

function defaultSink(line: string, level: LogLevel): void {
  if (level === "error") console.error(line);
  else console.info(line);
}

/** JSON logger with named events (`domain.action`) and explicit scalar fields. */
export function createLogger(service: string, options: LoggerOptions = {}, base: LogFields = {}): Logger {
  const sink = options.sink ?? defaultSink;
  const minLevel = LEVELS[options.minLevel ?? "info"];
  const now = options.now ?? (() => new Date());

  const log = (level: LogLevel, event: string, fields: LogFields = {}): void => {
    if (LEVELS[level] < minLevel) return;
    const safe: Record<string, LogValue> = {};
    for (const [key, value] of Object.entries({ ...base, ...fields })) {
      if (key === "time" || key === "level" || key === "service" || key === "event") continue;
      const sanitized = sanitizeLogField(key, value);
      if (sanitized !== undefined) safe[key] = sanitized;
    }
    const name = EVENT_NAME.test(event) ? event : "log.invalid_event_name";
    sink(JSON.stringify({ time: now().toISOString(), level, service, event: name, ...safe }), level);
  };

  return {
    log,
    debug: (event, fields) => log("debug", event, fields),
    info: (event, fields) => log("info", event, fields),
    warn: (event, fields) => log("warn", event, fields),
    error: (event, fields) => log("error", event, fields),
    child: fields => createLogger(service, options, { ...base, ...fields }),
  };
}

/** Collects log lines in memory, for tests that assert on events or on the absence of secrets. */
export function createMemoryLogger(service = "test"): Logger & { lines: () => Record<string, unknown>[] } {
  const lines: string[] = [];
  const logger = createLogger(service, { sink: line => lines.push(line), minLevel: "debug" });
  return Object.assign(logger, { lines: () => lines.map(line => JSON.parse(line) as Record<string, unknown>) });
}
