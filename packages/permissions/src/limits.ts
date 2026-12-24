export const POLICY_DOCUMENT_VERSION = "2026-01-01" as const;

/** Bounds shared by the validator, the TypeBox contracts and the database check constraints. */
export const POLICY_LIMITS = Object.freeze({
  actionsPerStatement: 50,
  conditionKeysPerStatement: 20,
  conditionValuesPerKey: 20,
  documentBytes: 64 * 1024,
  identifierLength: 256,
  resourcesPerStatement: 100,
  sidLength: 64,
  statements: 100,
} as const);
