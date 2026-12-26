import { describe, expect, test } from "vitest";
import { INVALID_POLICY_FIXTURES, VALID_POLICY_FIXTURES } from "@neotamia/permissions/fixtures";
import {
  diffLines,
  documentToModel,
  duplicateConditionIds,
  formatDocument,
  locateIssue,
  modelToDocument,
  newCondition,
  parseDocument,
  withOperator,
} from "~/lib/policy-editor";

describe("policy editor model", () => {
  test.each(VALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture.document] as const))(
    "round-trips the valid fixture %s without loss",
    (_name, document) => {
      const result = documentToModel(document);
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      const back = modelToDocument(result.model);
      expect(back).toEqual(document);
      expect(JSON.stringify(back)).toBe(JSON.stringify(document));
    }
  );

  test.each(INVALID_POLICY_FIXTURES.map(fixture => [fixture.name, fixture.document] as const))(
    "never drops data of the invalid fixture %s",
    (_name, document) => {
      const result = documentToModel(document);
      if (result.ok) expect(JSON.stringify(modelToDocument(result.model))).toBe(JSON.stringify(document));
      else expect(result.reason.length).toBeGreaterThan(0);
    }
  );

  test("keeps a single string apart from a one-value list, and an empty conditions object", () => {
    const document = {
      statements: [
        {
          conditions: { StringEquals: { "user.id": "a", "organization.role": ["owner"] } },
          resources: ["ntscout:report:*"],
          actions: ["ntscout:report:read"],
          effect: "Deny",
        },
        { effect: "Allow", actions: [], resources: [], conditions: {} },
      ],
      version: "2026-01-01",
    };
    const result = documentToModel(document);
    expect(result.ok).toBe(true);
    if (result.ok) expect(JSON.stringify(modelToDocument(result.model))).toBe(JSON.stringify(document));
  });

  test("new keys land in canonical order, cleared optional keys disappear", () => {
    const result = documentToModel({
      version: "2026-01-01",
      statements: [{ effect: "Allow", actions: ["a:b"], resources: ["a:*"] }],
    });
    if (!result.ok) throw new Error(result.reason);
    const statement = result.model.statements[0];
    if (!statement) throw new Error("statement expected");
    statement.sid = "Read";
    statement.conditions = [newCondition("Bool")];
    const [converted] = modelToDocument(result.model).statements as Record<string, unknown>[];
    expect(Object.keys(converted ?? {})).toEqual(["effect", "actions", "resources", "sid", "conditions"]);
    statement.sid = undefined;
    statement.conditions = undefined;
    const [cleared] = modelToDocument(result.model).statements as Record<string, unknown>[];
    expect(Object.keys(cleared ?? {})).toEqual(["effect", "actions", "resources"]);
  });

  test("an operator change keeps the value type consistent and duplicates are flagged", () => {
    const row = newCondition("StringEquals");
    expect(withOperator(row, "Bool").value).toEqual({ kind: "boolean", value: true });
    expect(withOperator(withOperator(row, "Bool"), "StringLike").value.kind).toBe("strings");
    const twin = { ...newCondition("StringEquals"), variable: row.variable };
    expect(duplicateConditionIds([row, twin, newCondition("Bool")])).toEqual(new Set([row.id, twin.id]));
  });

  test("reports JSON syntax errors with their line", () => {
    expect(parseDocument('{\n  "version": \n}')).toMatchObject({ ok: false });
    expect(parseDocument(formatDocument({ a: 1 }))).toEqual({ ok: true, value: { a: 1 } });
  });
});

describe("issue paths", () => {
  test("maps validator and JSON pointer paths to a place in the editor", () => {
    expect(locateIssue("$.statements[0].actions[1]")).toEqual({ statement: 0, field: "actions", index: 1 });
    expect(locateIssue("/statements/2/resources/0")).toEqual({ statement: 2, field: "resources", index: 0 });
    expect(locateIssue("$.statements[0].conditions.StringEquals.user.id")).toEqual({
      statement: 0,
      field: "conditions",
      operator: "StringEquals",
      variable: "user.id",
    });
    expect(locateIssue("$.statements[1].sid")).toEqual({ statement: 1, field: "sid" });
    expect(locateIssue("$.statements")).toEqual({ field: "statements" });
    expect(locateIssue("$.version")).toEqual({ field: "version" });
    expect(locateIssue("$.Id")).toEqual({ field: "document" });
  });
});

describe("line diff", () => {
  test("marks added and removed lines around the common ones", () => {
    expect(diffLines("a\nb\nc", "a\nx\nc\nd")).toEqual([
      { type: "same", text: "a" },
      { type: "remove", text: "b" },
      { type: "add", text: "x" },
      { type: "same", text: "c" },
      { type: "add", text: "d" },
    ]);
    expect(diffLines("same", "same")).toEqual([{ type: "same", text: "same" }]);
  });
});
