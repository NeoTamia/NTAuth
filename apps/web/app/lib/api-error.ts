import type { ApiProblem, ProblemIssue } from "@neotamia/ntauth-contracts";
import { isProblemCode, type ProblemCode } from "@neotamia/ntauth-contracts/problems";

/** Typed error of every API call: dispatch on `code`, show `requestId` for 5xx and network errors. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: ProblemCode | "NETWORK_ERROR" | "UNKNOWN_ERROR";
  readonly requestId: string | undefined;
  readonly issues: readonly ProblemIssue[];
  readonly retryAfterSeconds: number | undefined;

  constructor(init: {
    status: number;
    code: ApiError["code"];
    requestId?: string;
    issues?: readonly ProblemIssue[];
    retryAfterSeconds?: number;
  }) {
    super(init.code);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    this.issues = init.issues ?? [];
    this.retryAfterSeconds = init.retryAfterSeconds;
  }
}

/** Builds an ApiError from a status and a decoded body (RFC 9457 problem or anything else). */
export function toApiError(status: number, body: unknown, headers?: Headers): ApiError {
  const problem = body && typeof body === "object" ? (body as Partial<ApiProblem>) : {};
  const retryHeader = Number(headers?.get("retry-after"));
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
  });
}
