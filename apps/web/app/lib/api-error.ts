import type { ApiProblem, ProblemIssue } from "@neotamia/ntauth-contracts";
import { isProblemCode, type ProblemCode } from "@neotamia/ntauth-contracts/problems";

/** Typed error of every API call: dispatch on `code`, show `requestId` for 5xx and network errors. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: ProblemCode | "NETWORK_ERROR" | "UNKNOWN_ERROR";
  readonly requestId: string | undefined;
  readonly issues: readonly ProblemIssue[];
  readonly retryAfterSeconds: number | undefined;
  /**
   * Code of a non-RFC 9457 body (Better Auth `{ code }`, OAuth `{ error }`), kept for dispatch only:
   * it is never shown to the user.
   */
  readonly providerCode: string | undefined;

  constructor(init: {
    status: number;
    code: ApiError["code"];
    requestId?: string;
    issues?: readonly ProblemIssue[];
    retryAfterSeconds?: number;
    providerCode?: string;
  }) {
    super(init.code);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    this.issues = init.issues ?? [];
    this.retryAfterSeconds = init.retryAfterSeconds;
    this.providerCode = init.providerCode;
  }

  /** 5xx and network failures: the generic message with a copyable request ID and a retry. */
  get isUnexpected(): boolean {
    return this.status === 0 || this.status >= 500 || this.code === "UNKNOWN_ERROR";
  }
}

/** Builds an ApiError from a status and a decoded body (RFC 9457 problem or anything else). */
export function toApiError(status: number, body: unknown, headers?: Headers): ApiError {
  const problem = body && typeof body === "object" ? (body as Partial<ApiProblem> & { error?: unknown }) : {};
  const retryHeader = Number(headers?.get("retry-after"));
  const providerCode =
    typeof problem.code === "string" && !isProblemCode(problem.code)
      ? problem.code
      : typeof problem.error === "string"
        ? problem.error
        : undefined;
  return new ApiError({
    status,
    code: isProblemCode(problem.code) ? problem.code : status === 0 ? "NETWORK_ERROR" : "UNKNOWN_ERROR",
    ...(typeof problem.requestId === "string"
      ? { requestId: problem.requestId }
      : headers?.get("x-request-id")
        ? { requestId: headers.get("x-request-id") as string }
        : {}),
    ...(Array.isArray(problem.issues) ? { issues: problem.issues } : {}),
    ...(typeof problem.retryAfterSeconds === "number"
      ? { retryAfterSeconds: problem.retryAfterSeconds }
      : Number.isInteger(retryHeader) && retryHeader > 0
        ? { retryAfterSeconds: retryHeader }
        : {}),
    ...(providerCode ? { providerCode } : {}),
  });
}

/** Normalizes anything thrown by a page action into an ApiError. */
export function asApiError(failure: unknown): ApiError {
  return failure instanceof ApiError ? failure : new ApiError({ status: 0, code: "UNKNOWN_ERROR" });
}
