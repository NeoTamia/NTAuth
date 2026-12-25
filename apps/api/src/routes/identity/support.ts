// Helpers shared by the identity routes: Better Auth's password hasher (same algorithm as sign-in)
// and the translation of returned MFA refusals into problems. Refusals are returned by the
// repositories, not thrown, so failure counters and denial audits commit before the answer.
import type { MfaRefusal } from "@neotamia/ntauth-database/repositories/identity";
import { problemOf } from "../../http/problem";
import type { RouteDependencies } from "../dependencies";

export interface PasswordHasher {
  hash(password: string): Promise<string>;
  verify(input: { hash: string; password: string }): Promise<boolean>;
}

export function passwordHasher(auth: RouteDependencies["auth"]): PasswordHasher {
  return {
    async hash(password) {
      return (await auth.$context).password.hash(password);
    },
    async verify(input) {
      return (await auth.$context).password.verify(input);
    },
  };
}

/**
 * Problem for a refusal; MFA_LOCKED also carries Retry-After (SEC-04). One `problemOf` call per
 * code keeps each status literal, which the route response schemas need.
 */
export function refusalProblem(
  requestId: string,
  refusal: MfaRefusal,
  set: { headers: Record<string, unknown> },
  now: Date
) {
  switch (refusal.code) {
    case "MFA_LOCKED": {
      const retryAfterSeconds = Math.max(1, Math.ceil((refusal.lockedUntil.getTime() - now.getTime()) / 1000));
      set.headers["retry-after"] = String(retryAfterSeconds);
      return problemOf(requestId, "MFA_LOCKED", { retryAfterSeconds });
    }
    case "MFA_ENROLLMENT_REQUIRED":
      return problemOf(requestId, "MFA_ENROLLMENT_REQUIRED");
    case "MFA_CHALLENGE_REQUIRED":
      return problemOf(requestId, "MFA_CHALLENGE_REQUIRED");
    case "MFA_CHALLENGE_INVALID":
      return problemOf(requestId, "MFA_CHALLENGE_INVALID");
    case "CURRENT_PASSWORD_INVALID":
      return problemOf(requestId, "CURRENT_PASSWORD_INVALID");
  }
}
