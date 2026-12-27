import type { POLICY_DOCUMENT_VERSION } from "./limits";

export const POLICY_CONDITION_OPERATORS = Object.freeze([
  "StringEquals",
  "StringLike",
  "StringNotEquals",
  "Bool",
] as const);

export type PolicyConditionOperator = (typeof POLICY_CONDITION_OPERATORS)[number];
export type PolicyEffect = "Allow" | "Deny";
export type PolicyConditionValue = boolean | string | string[];

export interface PolicyStatement {
  sid?: string;
  effect: PolicyEffect;
  actions: string[];
  resources: string[];
  conditions?: Partial<Record<PolicyConditionOperator, Record<string, PolicyConditionValue>>>;
}

export interface PolicyDocument {
  version: typeof POLICY_DOCUMENT_VERSION;
  statements: PolicyStatement[];
}

export interface PolicyValidationIssue {
  code: "catalogue" | "duplicate" | "format" | "limit" | "required" | "scope" | "type" | "unknown";
  message: string;
  path: string;
}

export type PolicyValidationResult =
  { issues: []; ok: true; value: PolicyDocument } | { issues: PolicyValidationIssue[]; ok: false };

export interface PolicyValidationContext {
  /** Active catalogue entries of the service; when set, every identifier must be declared. */
  actions?: ReadonlySet<string>;
  resources?: ReadonlySet<string>;
  /** Every identifier must belong to this service key. */
  expectedService?: string;
}
