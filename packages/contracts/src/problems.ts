// Frozen catalogue of API error codes (spec 3.3). Clients dispatch on `code`; `type` is its slug.
// Adding a code goes through the integrator, since the web app translates every code.

export const PROBLEMS = {
  VALIDATION_ERROR: { status: 422, title: "Invalid request" },
  PARSE_ERROR: { status: 400, title: "Invalid request body" },
  PAYLOAD_TOO_LARGE: { status: 413, title: "Payload too large" },
  UNSUPPORTED_MEDIA_TYPE: { status: 415, title: "Unsupported media type" },
  CSRF_REJECTED: { status: 403, title: "Cross-site request rejected" },
  AUTHENTICATION_REQUIRED: { status: 401, title: "Authentication required" },
  INVALID_TOKEN: { status: 401, title: "Invalid token" },
  FORBIDDEN: { status: 403, title: "Forbidden" },
  NOT_FOUND: { status: 404, title: "Not found" },
  MFA_ENROLLMENT_REQUIRED: { status: 428, title: "MFA enrollment required" },
  MFA_CHALLENGE_REQUIRED: { status: 403, title: "MFA challenge required" },
  MFA_CHALLENGE_INVALID: { status: 403, title: "Invalid MFA code" },
  MFA_LOCKED: { status: 429, title: "MFA temporarily locked" },
  RATE_LIMITED: { status: 429, title: "Too many requests" },
  CURRENT_PASSWORD_INVALID: { status: 403, title: "Current password is invalid" },
  PASSWORD_RESET_INVALID: { status: 400, title: "Invalid password reset" },
  INVITATION_INVALID: { status: 400, title: "Invalid invitation" },
  ORGANIZATION_SLUG_TAKEN: { status: 409, title: "Organization slug already taken" },
  LAST_OWNER_REQUIRED: { status: 409, title: "The organization needs an active owner" },
  LAST_PLATFORM_ADMIN_REQUIRED: { status: 409, title: "The platform needs an active administrator" },
  SELF_MODIFICATION_FORBIDDEN: { status: 403, title: "You cannot change your own role or status" },
  USER_TRANSITION_INVALID: { status: 409, title: "Invalid user status transition" },
  SERVICE_KEY_TAKEN: { status: 409, title: "Service key already taken" },
  CATALOG_ENTRY_EXISTS: { status: 409, title: "Catalog entry already exists" },
  GROUP_NAME_TAKEN: { status: 409, title: "Group name already taken" },
  POLICY_NAME_TAKEN: { status: 409, title: "Policy name already taken" },
  SERVICE_GRANT_EXISTS: { status: 409, title: "Service grant already exists" },
  ATTACHMENT_EXISTS: { status: 409, title: "Attachment already exists" },
  OAUTH_CLIENT_EXISTS: { status: 409, title: "OAuth client already exists" },
  POLICY_INVALID: { status: 422, title: "Invalid policy document" },
  POLICY_VERSION_CONFLICT: { status: 409, title: "Policy version conflict" },
  PRINCIPAL_INVALID: { status: 422, title: "Invalid principal" },
  ORGANIZATION_CONTEXT_INVALID: { status: 400, title: "Invalid organization context" },
  NOT_READY: { status: 503, title: "Service not ready" },
  INTERNAL_ERROR: { status: 500, title: "Internal server error" },
} as const satisfies Record<string, { status: number; title: string }>;

export type ProblemCode = keyof typeof PROBLEMS;
export type ProblemStatus<Code extends ProblemCode> = (typeof PROBLEMS)[Code]["status"];

export const PROBLEM_CODES = Object.freeze(Object.keys(PROBLEMS) as ProblemCode[]);

/** `type` member of a problem: the kebab-case slug of its code. */
export function problemType(code: string): string {
  return code.toLowerCase().replaceAll("_", "-");
}

export function isProblemCode(value: unknown): value is ProblemCode {
  return typeof value === "string" && Object.hasOwn(PROBLEMS, value);
}
