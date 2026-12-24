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
 * Evaluates every condition of a statement (logical AND). Fails closed: an unknown operator or
 * variable, a missing context value or a type mismatch makes the statement not match.
 */
export function evaluatePolicyConditions(
  conditions: PolicyStatement["conditions"],
  context: PolicyConditionContext
): boolean {
  if (!conditions || Object.keys(conditions).length === 0) return true;
  for (const [operator, entries] of Object.entries(conditions)) {
    if (
      (operator !== "Bool" && !STRING_OPERATORS.has(operator)) ||
      !entries ||
      typeof entries !== "object" ||
      Object.keys(entries).length === 0
    ) {
      return false;
    }
    for (const [variable, expected] of Object.entries(entries)) {
      if (!isPolicyConditionVariable(variable)) return false;
      const actual = contextValue(context, variable);
      if (actual === undefined) return false;
      if (operator === "Bool") {
        if (typeof actual !== "boolean" || typeof expected !== "boolean" || actual !== expected) return false;
        continue;
      }
      if (typeof actual !== "string") return false;
      const values = expectedStrings(expected);
      if (!values) return false;
      if (operator === "StringEquals" && !values.includes(actual)) return false;
      if (operator === "StringNotEquals" && values.includes(actual)) return false;
      if (operator === "StringLike" && !values.some(pattern => matchesGlob(pattern, actual))) return false;
    }
  }
  return true;
}
