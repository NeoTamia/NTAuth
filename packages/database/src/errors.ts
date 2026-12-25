import type { ProblemCode } from "@neotamia/ntauth-contracts/problems";

/**
 * Expected business failure. Repositories throw it with a code of the frozen problem catalogue;
 * the API maps it to an RFC 9457 problem in `http/problem.ts`. `detail` describes this occurrence
 * and never contains secrets or submitted values.
 */
export class DomainError extends Error {
  readonly code: ProblemCode;
  readonly detail: string | undefined;
  readonly issues: readonly { path: string; code: string; message: string }[] | undefined;

  constructor(
    code: ProblemCode,
    options: { detail?: string; issues?: readonly { path: string; code: string; message: string }[] } = {}
  ) {
    super(code);
    this.name = "DomainError";
    this.code = code;
    this.detail = options.detail;
    this.issues = options.issues;
  }
}

/** Thrown by the frozen interfaces of the socle until their owning lot implements them. */
export class NotImplementedError extends Error {
  constructor(feature: string) {
    super(`${feature} is not implemented yet`);
    this.name = "NotImplementedError";
  }
}
