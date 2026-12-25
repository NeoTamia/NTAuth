// Pure model of the policy editor (spec 5.4): a visual model that converts back to the exact
// document it came from (same keys, same order, same values), a line diff of pretty JSON, and the
// mapping of validation issue paths to a place in the editor. A document the visual model cannot
// hold without losing data is reported as not representable: the JSON mode then stays authoritative.
import { POLICY_CONDITION_OPERATORS, POLICY_CONDITION_VARIABLE_TYPES } from "@neotamia/permissions";

export type ConditionOperator = (typeof POLICY_CONDITION_OPERATORS)[number];

export type ConditionValue =
  { kind: "boolean"; value: boolean } | { kind: "strings"; values: string[]; single: boolean };

export interface ConditionRow {
  id: string;
  operator: ConditionOperator;
  variable: string;
  value: ConditionValue;
}

export interface StatementModel {
  id: string;
  /** Key order of the source statement, replayed on conversion. */
  keyOrder: string[];
  sid: string | undefined;
  effect: "Allow" | "Deny";
  actions: string[];
  resources: string[];
  /** `undefined` when the statement has no `conditions` key; an empty list keeps `{}`. */
  conditions: ConditionRow[] | undefined;
}

export interface PolicyModel {
  keyOrder: string[];
  version: string;
  statements: StatementModel[];
}

export type ModelResult = { ok: true; model: PolicyModel } | { ok: false; reason: string };

const DOCUMENT_KEYS = ["version", "statements"];
const STATEMENT_KEYS = ["sid", "effect", "actions", "resources", "conditions"];
const OPERATORS = new Set<string>(POLICY_CONDITION_OPERATORS);

export const CONDITION_VARIABLES = Object.keys(
  POLICY_CONDITION_VARIABLE_TYPES
) as (keyof typeof POLICY_CONDITION_VARIABLE_TYPES)[];

let sequence = 0;
function nextId(prefix: string): string {
  sequence += 1;
  return `${prefix}-${sequence}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(entry => typeof entry === "string");
}

function orderedKeys(original: readonly string[], present: readonly string[], canonical: readonly string[]): string[] {
  const kept = original.filter(key => present.includes(key));
  const added = canonical.filter(key => present.includes(key) && !kept.includes(key));
  return [...kept, ...added];
}

/** Converts a document into the visual model, or explains why it cannot without losing data. */
export function documentToModel(document: unknown): ModelResult {
  if (!isRecord(document)) return { ok: false, reason: "Le document doit être un objet JSON." };
  const unknownKey = Object.keys(document).find(key => !DOCUMENT_KEYS.includes(key));
  if (unknownKey) return { ok: false, reason: `Le champ « ${unknownKey} » n'existe pas dans une policy.` };
  if (typeof document.version !== "string")
    return { ok: false, reason: "La version doit être une chaîne de caractères." };
  if (!Array.isArray(document.statements)) return { ok: false, reason: "« statements » doit être une liste." };

  const statements: StatementModel[] = [];
  for (const [index, statement] of document.statements.entries()) {
    const label = `Instruction ${index + 1}`;
    if (!isRecord(statement)) return { ok: false, reason: `${label} : une instruction doit être un objet.` };
    const extra = Object.keys(statement).find(key => !STATEMENT_KEYS.includes(key));
    if (extra) return { ok: false, reason: `${label} : le champ « ${extra} » n'est pas pris en charge.` };
    if (statement.effect !== "Allow" && statement.effect !== "Deny") {
      return { ok: false, reason: `${label} : l'effet doit être « Allow » ou « Deny ».` };
    }
    if (statement.sid !== undefined && typeof statement.sid !== "string") {
      return { ok: false, reason: `${label} : l'identifiant (sid) doit être une chaîne.` };
    }
    if (!isStringArray(statement.actions))
      return { ok: false, reason: `${label} : les actions doivent être une liste de chaînes.` };
    if (!isStringArray(statement.resources))
      return { ok: false, reason: `${label} : les ressources doivent être une liste de chaînes.` };

    let conditions: ConditionRow[] | undefined;
    if (statement.conditions !== undefined) {
      if (!isRecord(statement.conditions))
        return { ok: false, reason: `${label} : les conditions doivent être un objet.` };
      conditions = [];
      for (const [operator, entries] of Object.entries(statement.conditions)) {
        if (!OPERATORS.has(operator))
          return { ok: false, reason: `${label} : l'opérateur « ${operator} » n'est pas pris en charge.` };
        if (!isRecord(entries) || Object.keys(entries).length === 0) {
          return { ok: false, reason: `${label} : l'opérateur « ${operator} » doit contenir au moins une variable.` };
        }
        for (const [variable, raw] of Object.entries(entries)) {
          let value: ConditionValue;
          if (typeof raw === "boolean") value = { kind: "boolean", value: raw };
          else if (typeof raw === "string") value = { kind: "strings", values: [raw], single: true };
          else if (isStringArray(raw)) value = { kind: "strings", values: [...raw], single: false };
          else return { ok: false, reason: `${label} : la valeur de « ${variable} » n'est pas prise en charge.` };
          // Values are edited one per line: a value holding a line break cannot be shown faithfully.
          if (value.kind === "strings" && value.values.some(entry => entry.includes("\n"))) {
            return { ok: false, reason: `${label} : une valeur de « ${variable} » contient un retour à la ligne.` };
          }
          conditions.push({ id: nextId("condition"), operator: operator as ConditionOperator, variable, value });
        }
      }
    }

    statements.push({
      id: nextId("statement"),
      keyOrder: Object.keys(statement),
      sid: statement.sid as string | undefined,
      effect: statement.effect,
      actions: [...statement.actions],
      resources: [...statement.resources],
      conditions,
    });
  }

  return { ok: true, model: { keyOrder: Object.keys(document), version: document.version, statements } };
}

function conditionValueOf(value: ConditionValue): boolean | string | string[] {
  if (value.kind === "boolean") return value.value;
  return value.single && value.values.length === 1 ? (value.values[0] as string) : [...value.values];
}

/** Converts the visual model back to a document, keys in their original order. */
export function modelToDocument(model: PolicyModel): Record<string, unknown> {
  const statements = model.statements.map(statement => {
    const values: Record<string, unknown> = {
      sid: statement.sid,
      effect: statement.effect,
      actions: [...statement.actions],
      resources: [...statement.resources],
    };
    if (statement.conditions !== undefined) {
      const conditions: Record<string, Record<string, unknown>> = {};
      for (const row of statement.conditions) {
        const block = (conditions[row.operator] ??= {});
        block[row.variable] = conditionValueOf(row.value);
      }
      values.conditions = conditions;
    }
    const present = STATEMENT_KEYS.filter(key => values[key] !== undefined);
    return Object.fromEntries(orderedKeys(statement.keyOrder, present, STATEMENT_KEYS).map(key => [key, values[key]]));
  });
  const values: Record<string, unknown> = { version: model.version, statements };
  return Object.fromEntries(orderedKeys(model.keyOrder, DOCUMENT_KEYS, DOCUMENT_KEYS).map(key => [key, values[key]]));
}

/** Pretty JSON shown in the JSON mode and compared by the diff. */
export function formatDocument(document: unknown): string {
  return JSON.stringify(document, null, 2);
}

export type ParseResult = { ok: true; value: unknown } | { ok: false; message: string };

export function parseDocument(text: string): ParseResult {
  try {
    return { ok: true, value: JSON.parse(text) as unknown };
  } catch (failure) {
    const detail = failure instanceof SyntaxError ? /position (\d+)/.exec(failure.message)?.[1] : undefined;
    if (detail === undefined) return { ok: false, message: "Le JSON est invalide." };
    const before = text.slice(0, Number(detail));
    const line = before.split("\n").length;
    return { ok: false, message: `Le JSON est invalide (ligne ${line}).` };
  }
}

export function newStatement(effect: "Allow" | "Deny" = "Allow"): StatementModel {
  return {
    id: nextId("statement"),
    keyOrder: [],
    sid: undefined,
    effect,
    actions: [],
    resources: [],
    conditions: undefined,
  };
}

export function newCondition(operator: ConditionOperator = "StringEquals"): ConditionRow {
  return {
    id: nextId("condition"),
    operator,
    variable: operator === "Bool" ? "user.email_verified" : "organization.role",
    value: operator === "Bool" ? { kind: "boolean", value: true } : { kind: "strings", values: [""], single: true },
  };
}

/** Keeps a row consistent when its operator changes: Bool takes a boolean, the others strings. */
export function withOperator(row: ConditionRow, operator: ConditionOperator): ConditionRow {
  if (operator === "Bool" && row.value.kind !== "boolean")
    return { ...row, operator, value: { kind: "boolean", value: true } };
  if (operator !== "Bool" && row.value.kind === "boolean")
    return { ...row, operator, value: { kind: "strings", values: [""], single: true } };
  return { ...row, operator };
}

/** Rows that collide on (operator, variable): only the last one would survive in the document. */
export function duplicateConditionIds(rows: readonly ConditionRow[]): Set<string> {
  const seen = new Map<string, string>();
  const duplicates = new Set<string>();
  for (const row of rows) {
    const key = `${row.operator}|${row.variable}`;
    const previous = seen.get(key);
    if (previous) {
      duplicates.add(previous);
      duplicates.add(row.id);
    }
    seen.set(key, row.id);
  }
  return duplicates;
}

/** Example read policy proposed when an organization has no policy yet. */
export function readPolicyExample(
  service: string,
  catalog: readonly { kind: "action" | "resource"; identifier: string; status: string }[]
): Record<string, unknown> | undefined {
  const active = catalog.filter(entry => entry.status === "active");
  const actions = active.filter(entry => entry.kind === "action").map(entry => entry.identifier);
  const resources = active.filter(entry => entry.kind === "resource").map(entry => entry.identifier);
  const action = actions.find(identifier => identifier.endsWith(":read")) ?? actions[0];
  const resource = resources.find(identifier => identifier.endsWith(":*")) ?? resources[0];
  if (!action || !resource || !action.startsWith(`${service}:`)) return undefined;
  return {
    version: "2026-01-01",
    statements: [{ sid: "Read", effect: "Allow", actions: [action], resources: [resource] }],
  };
}

// --- Issues ------------------------------------------------------------------------------------

export interface IssueLocation {
  statement?: number;
  field?: "sid" | "effect" | "actions" | "resources" | "conditions" | "version" | "statements" | "document";
  index?: number;
  operator?: string;
  variable?: string;
}

/**
 * Locates an issue path: `$.statements[0].actions[1]` (@neotamia/permissions), or a JSON pointer
 * such as `/statements/0/actions/1` (server validation of the request body).
 */
export function locateIssue(path: string): IssueLocation {
  const normalized = path.startsWith("/")
    ? `$${path
        .split("/")
        .slice(1)
        .map(part => (/^\d+$/.test(part) ? `[${part}]` : `.${part.replaceAll("~1", "/").replaceAll("~0", "~")}`))
        .join("")}`
    : path;
  if (normalized === "$" || normalized === "") return { field: "document" };
  if (normalized === "$.version") return { field: "version" };
  const statementMatch = /^\$\.statements(?:\[(\d+)\])?(.*)$/.exec(normalized);
  if (!statementMatch) return { field: "document" };
  if (statementMatch[1] === undefined) return { field: "statements" };
  const statement = Number(statementMatch[1]);
  const rest = statementMatch[2] ?? "";
  const field = /^\.(sid|effect|actions|resources|conditions)/.exec(rest)?.[1] as IssueLocation["field"] | undefined;
  if (!field) return { statement };
  const location: IssueLocation = { statement, field };
  const after = rest.slice(field.length + 1);
  const index = /^\[(\d+)\]/.exec(after)?.[1];
  if (index !== undefined) location.index = Number(index);
  if (field === "conditions") {
    const conditionMatch = /^\.([A-Za-z]+)(?:\.(.+))?$/.exec(after);
    if (conditionMatch?.[1]) location.operator = conditionMatch[1];
    if (conditionMatch?.[2]) location.variable = conditionMatch[2];
  }
  return location;
}

/** A validation issue with its place in the editor. */
export interface LocatedIssue {
  path: string;
  code: string;
  location: IssueLocation;
}

export function locateIssues(issues: readonly { path: string; code: string }[]): LocatedIssue[] {
  return issues.map(issue => ({ path: issue.path, code: issue.code, location: locateIssue(issue.path) }));
}

const FIELD_LABELS: Record<NonNullable<IssueLocation["field"]>, string> = {
  sid: "identifiant",
  effect: "effet",
  actions: "actions",
  resources: "ressources",
  conditions: "conditions",
  version: "version",
  statements: "instructions",
  document: "document",
};

/** "Instruction 1, actions, entrée 2". */
export function describeLocation(location: IssueLocation): string {
  const parts: string[] = [];
  if (location.statement !== undefined) parts.push(`Instruction ${location.statement + 1}`);
  if (location.field) parts.push(FIELD_LABELS[location.field]);
  if (location.index !== undefined) parts.push(`entrée ${location.index + 1}`);
  if (location.operator)
    parts.push(location.variable ? `${location.operator} ${location.variable}` : location.operator);
  return parts.join(", ") || "Document";
}

const ISSUE_CODE_MESSAGES: Record<string, string> = {
  catalogue: "n'est pas déclaré dans le catalogue du service.",
  duplicate: "est en double.",
  format: "a un format invalide.",
  limit: "dépasse la limite autorisée.",
  required: "est obligatoire et ne peut pas être vide.",
  scope: "appartient à un autre service.",
  type: "n'a pas le bon type.",
  unknown: "n'est pas un champ reconnu.",
  minLength: "est trop court.",
  maxLength: "est trop long.",
  pattern: "a un format invalide.",
};

/** French message of an issue code; the server or validator message is never shown as is. */
export function issueText(code: string): string {
  return ISSUE_CODE_MESSAGES[code] ?? "est invalide.";
}

// --- Line diff ---------------------------------------------------------------------------------

export interface DiffLine {
  type: "same" | "add" | "remove";
  text: string;
}

/** Longest-common-subsequence line diff, enough for policy documents (at most a few thousand lines). */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  if (a.length * b.length > 4_000_000) {
    return [...a.map(text => ({ type: "remove" as const, text })), ...b.map(text => ({ type: "add" as const, text }))];
  }
  const table = Array.from({ length: a.length + 1 }, () => new Uint32Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i--) {
    const row = table[i] as Uint32Array;
    const below = table[i + 1] as Uint32Array;
    for (let j = b.length - 1; j >= 0; j--) {
      row[j] = a[i] === b[j] ? (below[j + 1] as number) + 1 : Math.max(below[j] as number, row[j + 1] as number);
    }
  }
  const result: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      result.push({ type: "same", text: a[i] as string });
      i++;
      j++;
    } else if (((table[i + 1] as Uint32Array)[j] as number) >= ((table[i] as Uint32Array)[j + 1] as number)) {
      result.push({ type: "remove", text: a[i] as string });
      i++;
    } else {
      result.push({ type: "add", text: b[j] as string });
      j++;
    }
  }
  while (i < a.length) result.push({ type: "remove", text: a[i++] as string });
  while (j < b.length) result.push({ type: "add", text: b[j++] as string });
  return result;
}
