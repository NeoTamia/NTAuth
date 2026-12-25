// The only place that builds RFC 9457 problem documents in the API (SEC-18). Every route, hook and
// the Better Auth mount answer errors through `problemOf`, so `code`, `type`, `title` and
// `requestId` are always consistent.
import { PROBLEMS, problemType, type ProblemCode, type ProblemIssue } from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import { NotFound, ParseError, ValidationError, problem } from "elysia";

export interface ProblemExtras {
  detail?: string;
  issues?: readonly ProblemIssue[];
  retryAfterSeconds?: number;
}

/** Builds the problem response for a catalogue code; the status comes from the frozen catalogue. */
export function problemOf<const Code extends ProblemCode>(requestId: string, code: Code, extras: ProblemExtras = {}) {
  const { status, title } = PROBLEMS[code];
  return problem(status as (typeof PROBLEMS)[Code]["status"], {
    type: problemType(code),
    code,
    title,
    requestId,
    ...(extras.detail === undefined ? {} : { detail: extras.detail }),
    ...(extras.issues === undefined ? {} : { issues: extras.issues.slice(0, 100) }),
    ...(extras.retryAfterSeconds === undefined ? {} : { retryAfterSeconds: extras.retryAfterSeconds }),
  });
}

interface ValidationIssueSource {
  path?: unknown;
  instancePath?: unknown;
  keyword?: unknown;
  message?: unknown;
}

/** Where validation failed, with TypeBox's keyword as the code; never the submitted value. */
export function validationIssues(error: ValidationError): ProblemIssue[] {
  const all = (error as unknown as { all?: unknown }).all;
  const entries = Array.isArray(all) ? (all as ValidationIssueSource[]) : [];
  const on = (error as unknown as { type?: unknown }).type;
  const prefix = typeof on === "string" ? `${on}:` : "";
  return entries.slice(0, 100).map(entry => {
    const path =
      typeof entry.instancePath === "string" ? entry.instancePath : typeof entry.path === "string" ? entry.path : "";
    return {
      path: `${prefix}${path || "/"}`.slice(0, 512),
      code: typeof entry.keyword === "string" ? entry.keyword.slice(0, 64) : "invalid",
      message: typeof entry.message === "string" ? entry.message.slice(0, 512) : "Invalid value",
    };
  });
}

/** Maps known errors to their problem; anything else is a 500 without details. */
export function problemFromError(requestId: string, error: unknown) {
  if (error instanceof DomainError) {
    return problemOf(requestId, error.code, {
      ...(error.detail === undefined ? {} : { detail: error.detail }),
      ...(error.issues === undefined ? {} : { issues: error.issues }),
    });
  }
  if (error instanceof ValidationError && error.status === 422) {
    return problemOf(requestId, "VALIDATION_ERROR", { issues: validationIssues(error) });
  }
  if (error instanceof ParseError) return problemOf(requestId, "PARSE_ERROR");
  if (error instanceof NotFound) return problemOf(requestId, "NOT_FOUND");
  return undefined;
}
