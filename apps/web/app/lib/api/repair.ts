// The Eden client of packages/api-client parses every date-like string of a JSON response into a
// Date (its `parseDate` default). That is right for DateTimeSchema fields and wrong inside policy
// documents, whose `version` is the literal "2026-01-01" and whose condition values are free text.
// `repairPolicyDocuments` walks a response and turns Dates found under a `statements` array back
// into strings, and a Date `version` next to `statements` back into the document version.
// Limit: a condition value like "2026-01-01" comes back exactly; an arbitrary date-like format
// ("01/02/2026") is restored in ISO form. Fix at the source: `parseDate: false` in the client.
import { POLICY_DOCUMENT_VERSION } from "@neotamia/permissions";

function dateToText(value: Date): string {
  const iso = value.toISOString();
  return iso.endsWith("T00:00:00.000Z") ? iso.slice(0, 10) : iso;
}

function restoreStrings(value: unknown): unknown {
  if (value instanceof Date) return dateToText(value);
  if (Array.isArray(value)) return value.map(restoreStrings);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, restoreStrings(entry)]));
  }
  return value;
}

export function repairPolicyDocuments<T>(value: T): T {
  if (Array.isArray(value)) return value.map(repairPolicyDocuments) as T;
  if (!value || typeof value !== "object" || value instanceof Date) return value;
  const source = value as Record<string, unknown>;
  const hasStatements = Array.isArray(source.statements);
  const result: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(source)) {
    if (hasStatements && key === "statements") result[key] = restoreStrings(entry);
    else if (hasStatements && key === "version" && entry instanceof Date) result[key] = POLICY_DOCUMENT_VERSION;
    else result[key] = repairPolicyDocuments(entry);
  }
  return result as T;
}
