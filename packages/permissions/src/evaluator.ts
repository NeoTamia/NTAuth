import { policyConditionOutcome, type PolicyConditionContext } from "./conditions";
import type { PolicyStatement } from "./types";
import { isPolicyIdentifier } from "./validation";

export type PolicyDecisionReason = "explicit_allow" | "explicit_deny" | "implicit_deny";

export interface PolicyDecision {
  allowed: boolean;
  matchedAllowStatements: string[];
  matchedDenyStatements: string[];
  reason: PolicyDecisionReason;
}

export interface PolicyEvaluationRequest {
  action: string;
  resource: string;
  context: PolicyConditionContext;
  statements: readonly PolicyStatement[];
}

const IMPLICIT_DENY: PolicyDecision = Object.freeze({
  allowed: false,
  matchedAllowStatements: [],
  matchedDenyStatements: [],
  reason: "implicit_deny",
});

function concreteIdentifier(value: string, kind: "action" | "resource"): boolean {
  return !value.includes("*") && isPolicyIdentifier(value, kind);
}

/** Exact match, or a single trailing `:*` covering at least one more segment character. */
export function matchesPolicyIdentifier(pattern: string, value: string): boolean {
  if (pattern === value) return true;
  if (!pattern.endsWith(":*")) return false;
  const prefix = pattern.slice(0, -1);
  return value.startsWith(prefix) && value.length > prefix.length;
}

/** Fail closed (spec 1.3, V2-17): a condition that cannot be decided applies a Deny, never an Allow. */
function conditionsApply(statement: PolicyStatement, context: PolicyConditionContext): boolean {
  const outcome = policyConditionOutcome(statement.conditions, context);
  return outcome === "match" || (outcome === "undecidable" && statement.effect === "Deny");
}

function statementMatches(statement: PolicyStatement, request: Omit<PolicyEvaluationRequest, "statements">): boolean {
  return (
    (statement.effect === "Allow" || statement.effect === "Deny") &&
    Array.isArray(statement.actions) &&
    statement.actions.some(pattern => matchesPolicyIdentifier(pattern, request.action)) &&
    Array.isArray(statement.resources) &&
    statement.resources.some(pattern => matchesPolicyIdentifier(pattern, request.resource)) &&
    conditionsApply(statement, request.context)
  );
}

/**
 * Deny-first evaluation: implicit deny, explicit `Deny` wins over any `Allow`. The request must
 * name a concrete action and resource (no wildcard). Matched statement IDs are sorted.
 */
export function evaluatePolicy(request: PolicyEvaluationRequest): PolicyDecision {
  if (!concreteIdentifier(request.action, "action") || !concreteIdentifier(request.resource, "resource")) {
    return { ...IMPLICIT_DENY, matchedAllowStatements: [], matchedDenyStatements: [] };
  }
  const allow: string[] = [];
  const deny: string[] = [];
  request.statements.forEach((statement, index) => {
    if (!statementMatches(statement, request)) return;
    const identifier = statement.sid ?? `statement:${index}`;
    if (statement.effect === "Deny") deny.push(identifier);
    else allow.push(identifier);
  });
  allow.sort();
  deny.sort();
  if (deny.length > 0)
    return { allowed: false, matchedAllowStatements: allow, matchedDenyStatements: deny, reason: "explicit_deny" };
  if (allow.length > 0)
    return { allowed: true, matchedAllowStatements: allow, matchedDenyStatements: [], reason: "explicit_allow" };
  return { ...IMPLICIT_DENY, matchedAllowStatements: [], matchedDenyStatements: [] };
}
