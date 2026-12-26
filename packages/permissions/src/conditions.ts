import { matchesGlob } from "./glob";
import type { PolicyStatement } from "./types";

/** Condition variables of the V1 document, with their type (spec 1.3). */
export const POLICY_CONDITION_VARIABLE_TYPES = Object.freeze({
  "organization.id": "string",
  "organization.role": "string",
  "organization.slug": "string",
  "service.environment": "string",
  "service.key": "string",
  "user.email": "string",
  "user.email_verified": "boolean",
  "user.id": "string",
  "user.name": "string",
} as const);

export type PolicyConditionVariable = keyof typeof POLICY_CONDITION_VARIABLE_TYPES;
export interface PolicyConditionContext {
  organization?: Partial<Record<"id" | "role" | "slug", string>>;
  service?: Partial<Record<"environment" | "key", string>>;
  user?: Partial<Record<"email" | "id" | "name", string> & Record<"email_verified", boolean>>;
}

const STRING_OPERATORS = new Set(["StringEquals", "StringLike", "StringNotEquals"]);

export function isPolicyConditionVariable(value: string): value is PolicyConditionVariable {
  return Object.hasOwn(POLICY_CONDITION_VARIABLE_TYPES, value);
}

export function policyConditionVariableType(value: PolicyConditionVariable): "string" | "boolean" {
  return POLICY_CONDITION_VARIABLE_TYPES[value];
}

function contextValue(context: PolicyConditionContext, variable: PolicyConditionVariable): unknown {
  const [namespace, key] = variable.split(".") as [keyof PolicyConditionContext, string];
  const values = context[namespace] as Record<string, unknown> | undefined;
  return values?.[key];
}

function expectedStrings(value: unknown): string[] | undefined {
  const values = Array.isArray(value) ? value : [value];
  return values.length > 0 && values.every(entry => typeof entry === "string") ? (values as string[]) : undefined;
}

/**
 * Outcome of a statement's conditions (logical AND, three-valued). `undecidable`: an unknown
 * operator or variable, a missing context value, a type mismatch or a malformed value, with no
 * condition decided false. The evaluator fails closed on it (spec 1.3, V2-17): an `Allow` does not
 * apply, a `Deny` does.
 */
export type PolicyConditionOutcome = "match" | "no_match" | "undecidable";

function conditionOutcome(operator: string, actual: unknown, expected: unknown): PolicyConditionOutcome {
  if (actual === undefined) return "undecidable";
  if (operator === "Bool") {
    if (typeof actual !== "boolean" || typeof expected !== "boolean") return "undecidable";
    return actual === expected ? "match" : "no_match";
  }
  if (typeof actual !== "string") return "undecidable";
  const values = expectedStrings(expected);
  if (!values) return "undecidable";
  if (operator === "StringEquals") return values.includes(actual) ? "match" : "no_match";
  if (operator === "StringNotEquals") return values.includes(actual) ? "no_match" : "match";
  return values.some(pattern => matchesGlob(pattern, actual)) ? "match" : "no_match";
}

export function policyConditionOutcome(
  conditions: PolicyStatement["conditions"],
  context: PolicyConditionContext
): PolicyConditionOutcome {
  if (!conditions || Object.keys(conditions).length === 0) return "match";
  let undecidable = false;
  for (const [operator, entries] of Object.entries(conditions)) {
    if (
      (operator !== "Bool" && !STRING_OPERATORS.has(operator)) ||
      !entries ||
      typeof entries !== "object" ||
      Object.keys(entries).length === 0
    ) {
      undecidable = true;
      continue;
    }
    for (const [variable, expected] of Object.entries(entries)) {
      const outcome = isPolicyConditionVariable(variable)
        ? conditionOutcome(operator, contextValue(context, variable), expected)
        : "undecidable";
      // A condition decided false settles the statement whatever the others are.
      if (outcome === "no_match") return "no_match";
      if (outcome === "undecidable") undecidable = true;
    }
  }
  return undecidable ? "undecidable" : "match";
}

/**
 * Whether every condition of a statement holds (logical AND). Fails closed for an `Allow`: an
 * undecidable condition does not hold. The evaluator uses `policyConditionOutcome`, so that an
 * undecidable condition makes a `Deny` apply.
 */
export function evaluatePolicyConditions(
  conditions: PolicyStatement["conditions"],
  context: PolicyConditionContext
): boolean {
  return policyConditionOutcome(conditions, context) === "match";
}
