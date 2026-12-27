/**
 * Errors a resource server answers with. The three codes shared with the NTAuth API keep its status
 * and title (checked by the contract parity test); the two others only exist on resource servers.
 */
export const NTAUTH_PROBLEMS = Object.freeze({
  AUTHENTICATION_REQUIRED: { status: 401, title: "Authentication required" },
  INVALID_TOKEN: { status: 401, title: "Invalid token" },
  INSUFFICIENT_SCOPE: { status: 403, title: "Insufficient scope" },
  FORBIDDEN: { status: 403, title: "Forbidden" },
  NTAUTH_UNAVAILABLE: { status: 503, title: "NTAuth unavailable" },
} as const);

export type NTAuthErrorCode = keyof typeof NTAUTH_PROBLEMS;
export type NTAuthErrorStatus = (typeof NTAUTH_PROBLEMS)[NTAuthErrorCode]["status"];

/** RFC 9457 body served for an `NTAuthError`. Extension members (such as `requestId`) may follow. */
export interface NTAuthProblem {
  type: string;
  code: NTAuthErrorCode;
  title: string;
  status: NTAuthErrorStatus;
  [extension: string]: unknown;
}

export interface NTAuthErrorOptions {
  /** Scopes the token lacks, sent in the `scope` attribute of `WWW-Authenticate` (RFC 6750 3). */
  scopes?: readonly string[];
  /** Internal reason, for server-side logs only: never serialized into the response. */
  cause?: unknown;
}

/** `type` member of a problem: the kebab-case slug of its code, as in the NTAuth API. */
export function problemType(code: NTAuthErrorCode): string {
  return code.toLowerCase().replaceAll("_", "-");
}

/**
 * Authentication or authorization failure. The response never carries the reason of a refusal
 * (which claim failed, what NTAuth answered): that detail stays in `cause` for server-side logs.
 */
export class NTAuthError extends Error {
  readonly code: NTAuthErrorCode;
  readonly status: NTAuthErrorStatus;
  readonly scopes: readonly string[];

  constructor(code: NTAuthErrorCode, options: NTAuthErrorOptions = {}) {
    super(NTAUTH_PROBLEMS[code].title, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "NTAuthError";
    this.code = code;
    this.status = NTAUTH_PROBLEMS[code].status;
    this.scopes = options.scopes ?? [];
  }

  /** Problem document; `extensions` adds members such as the resource server's `requestId`. */
  toProblem(extensions: Record<string, unknown> = {}): NTAuthProblem {
    return {
      ...extensions,
      type: problemType(this.code),
      code: this.code,
      title: NTAUTH_PROBLEMS[this.code].title,
      status: this.status,
    };
  }

  /** `WWW-Authenticate` challenge (RFC 6750 3), or undefined when the failure is not about the token. */
  challenge(): string | undefined {
    switch (this.code) {
      // RFC 6750 3.1: a request without credentials gets a challenge without an error code.
      case "AUTHENTICATION_REQUIRED":
        return "Bearer";
      case "INVALID_TOKEN":
        return 'Bearer error="invalid_token"';
      case "INSUFFICIENT_SCOPE":
        return this.scopes.length > 0
          ? `Bearer error="insufficient_scope", scope="${this.scopes.join(" ")}"`
          : 'Bearer error="insufficient_scope"';
      default:
        return undefined;
    }
  }

  /** Response headers: problem media type, no caching, and the Bearer challenge when relevant. */
  headers(): Record<string, string> {
    const challenge = this.challenge();
    return {
      "content-type": "application/problem+json",
      "cache-control": "no-store",
      ...(challenge === undefined ? {} : { "www-authenticate": challenge }),
    };
  }

  toResponse(extensions: Record<string, unknown> = {}): Response {
    return new Response(JSON.stringify(this.toProblem(extensions)), { status: this.status, headers: this.headers() });
  }
}

/** Invalid `NTAuthOptions`: thrown at construction, before the service serves any request. */
export class NTAuthConfigurationError extends TypeError {
  constructor(message: string) {
    super(`@neotamia/elysia-auth: ${message}`);
    this.name = "NTAuthConfigurationError";
  }
}
