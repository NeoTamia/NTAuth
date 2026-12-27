// 422 VALIDATION_ERROR and POLICY_INVALID: errors shown at the field (`issues[].path`), focus on the
// first faulty field (spec 5.1). `fields` maps an issue path to the id of its control.
import type { ApiError } from "~/lib/api-error";
import { problemMessage } from "~/lib/messages";

const ISSUE_MESSAGES: Record<string, string> = {
  required: "Ce champ est obligatoire.",
  format: "Le format n'est pas valide.",
  minLength: "Trop court.",
  maxLength: "Trop long.",
  pattern: "Le format n'est pas valide.",
};

export function issueMessage(code: string): string {
  return ISSUE_MESSAGES[code] ?? "Valeur invalide.";
}

export function useFormErrors(fields: Record<string, string>) {
  const errors = ref<Record<string, string>>({});
  const general = ref("");

  function clear() {
    errors.value = {};
    general.value = "";
  }

  /** Spreads an ApiError over the form; returns true when at least one field got an error. */
  async function apply(error: ApiError): Promise<boolean> {
    clear();
    const next: Record<string, string> = {};
    for (const issue of error.issues) {
      const key = Object.keys(fields).find(
        field => issue.path === field || issue.path.endsWith(`/${field}`) || issue.path.endsWith(`.${field}`)
      );
      if (key && !next[key]) next[key] = issueMessage(issue.code);
    }
    errors.value = next;
    general.value = problemMessage(error.code);
    const first = Object.keys(fields).find(field => next[field]);
    if (first && import.meta.client) {
      await nextTick();
      document.getElementById(fields[first] as string)?.focus();
    }
    return Boolean(first);
  }

  function set(field: string, message: string) {
    errors.value = { ...errors.value, [field]: message };
  }

  return { errors, general, clear, apply, set };
}
