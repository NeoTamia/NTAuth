<script setup lang="ts">
  // Document of a policy (spec 5.4): visual and JSON modes kept in sync without loss, local
  // validation (@neotamia/permissions) then server validation (catalogue), save as a new version
  // with optimistic concurrency, and the version conflict with its diff.
  import type { CatalogEntry, Policy, PolicyDocumentContract } from "@neotamia/ntauth-contracts";
  import { validatePolicyDocument } from "@neotamia/permissions";
  import { CircleCheck, CircleAlert, Plus } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import type { PolicyValidationResult } from "~/lib/api/contract";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import {
    describeLocation,
    documentToModel,
    formatDocument,
    issueText,
    locateIssues,
    modelToDocument,
    newStatement,
    parseDocument,
    type PolicyModel,
    type StatementModel,
  } from "~/lib/policy-editor";
  import { cn } from "~/lib/utils";

  const props = defineProps<{ policy: Policy; catalog: readonly CatalogEntry[]; readOnly: boolean }>();
  const emit = defineEmits<{ saved: [policy: Policy] }>();

  const { v1, call } = useApi();
  const toast = useToast();

  const mode = ref<"visual" | "json">("visual");
  const draft = ref<unknown>(null);
  const jsonText = ref("");
  const parseError = ref("");
  const model = ref<PolicyModel | null>(null);
  const notRepresentable = ref("");

  function load(document: unknown) {
    draft.value = structuredClone(toRaw(document));
    jsonText.value = formatDocument(draft.value);
    parseError.value = "";
    const result = documentToModel(draft.value);
    model.value = result.ok ? result.model : null;
    notRepresentable.value = result.ok ? "" : result.reason;
    if (!result.ok) mode.value = "json";
  }
  watch(
    () => [props.policy.id, props.policy.currentVersion] as const,
    () => {
      load(props.policy.document);
      conflict.value = null;
      serverIssues.value = [];
    },
    { immediate: false }
  );

  // --- Catalogue -----------------------------------------------------------------------------
  const active = computed(() =>
    props.catalog.filter(entry => entry.status === "active" && entry.service === props.policy.service)
  );
  const actionOptions = computed(() => active.value.filter(entry => entry.kind === "action"));
  const resourceOptions = computed(() => active.value.filter(entry => entry.kind === "resource"));
  const catalogEmpty = computed(() => actionOptions.value.length === 0);
  const validationContext = computed(() => ({
    expectedService: props.policy.service,
    actions: new Set(actionOptions.value.map(entry => entry.identifier)),
    resources: new Set(resourceOptions.value.map(entry => entry.identifier)),
  }));

  // --- Sync ----------------------------------------------------------------------------------
  function updateModel(next: PolicyModel) {
    model.value = next;
    draft.value = modelToDocument(next);
    jsonText.value = formatDocument(draft.value);
  }
  function updateStatement(index: number, statement: StatementModel) {
    if (!model.value) return;
    const statements = [...model.value.statements];
    statements[index] = statement;
    updateModel({ ...model.value, statements });
  }
  function removeStatement(index: number) {
    if (!model.value) return;
    updateModel({ ...model.value, statements: model.value.statements.filter((_, position) => position !== index) });
  }
  function moveStatement(index: number, offset: -1 | 1) {
    if (!model.value) return;
    const statements = [...model.value.statements];
    const [moved] = statements.splice(index, 1);
    if (!moved) return;
    statements.splice(index + offset, 0, moved);
    updateModel({ ...model.value, statements });
  }
  function duplicateStatement(index: number) {
    if (!model.value) return;
    const source = model.value.statements[index];
    if (!source) return;
    const copy: StatementModel = {
      ...structuredClone(toRaw(source)),
      id: newStatement().id,
      sid: undefined,
      conditions: source.conditions?.map(row =>
        Object.assign(structuredClone(toRaw(row)), { id: `${row.id}-copy-${Date.now()}` })
      ),
    };
    const statements = [...model.value.statements];
    statements.splice(index + 1, 0, copy);
    updateModel({ ...model.value, statements });
  }
  function addStatement() {
    if (!model.value) return;
    updateModel({ ...model.value, statements: [...model.value.statements, newStatement()] });
  }

  function onJsonInput(text: string) {
    jsonText.value = text;
    const parsed = parseDocument(text);
    if (!parsed.ok) {
      parseError.value = parsed.message;
      return;
    }
    parseError.value = "";
    draft.value = parsed.value;
  }

  function switchMode(next: "visual" | "json") {
    if (next === mode.value) return;
    if (next === "json") {
      jsonText.value = formatDocument(draft.value);
      mode.value = "json";
      return;
    }
    if (parseError.value) return;
    const result = documentToModel(draft.value);
    model.value = result.ok ? result.model : null;
    notRepresentable.value = result.ok ? "" : result.reason;
    mode.value = "visual";
  }

  // --- Validation ----------------------------------------------------------------------------
  const local = computed(() =>
    parseError.value ? null : validatePolicyDocument(draft.value, validationContext.value)
  );
  const serverIssues = ref<PolicyValidationResult["issues"]>([]);
  const serverChecked = ref<string>("");
  const checking = ref(false);
  const draftKey = computed(() => (parseError.value ? "" : JSON.stringify(draft.value)));
  const dirty = computed(() => !parseError.value && draftKey.value !== JSON.stringify(props.policy.document));

  let timer: ReturnType<typeof setTimeout> | undefined;
  async function checkOnServer(): Promise<boolean> {
    const key = draftKey.value;
    if (!key || !local.value?.ok) return false;
    if (serverChecked.value === key) return serverIssues.value.length === 0;
    checking.value = true;
    try {
      const result = await call(() =>
        v1.policies.validate.post({ service: props.policy.service, document: draft.value })
      );
      if (draftKey.value === key) {
        serverIssues.value = result.valid ? [] : result.issues;
        serverChecked.value = key;
      }
      return result.valid;
    } catch {
      // The save itself revalidates; a failed check must not block typing.
      return true;
    } finally {
      checking.value = false;
    }
  }
  watch(draftKey, () => {
    serverIssues.value = [];
    serverChecked.value = "";
    clearTimeout(timer);
    if (dirty.value && local.value?.ok) timer = setTimeout(checkOnServer, 600);
  });
  onBeforeUnmount(() => clearTimeout(timer));

  const issues = computed(() => {
    if (parseError.value) return [];
    if (local.value && !local.value.ok) return locateIssues(local.value.issues);
    return locateIssues(serverIssues.value);
  });
  const valid = computed(() => !parseError.value && Boolean(local.value?.ok) && serverIssues.value.length === 0);
  const canSave = computed(() => !props.readOnly && dirty.value && valid.value && !saving.value);

  // --- Save ----------------------------------------------------------------------------------
  const saving = ref(false);
  const saveError = ref("");
  const conflict = ref<Policy | null>(null);

  async function save() {
    if (!canSave.value) return;
    saveError.value = "";
    saving.value = true;
    try {
      if (!(await checkOnServer())) return;
      // Validated above: the draft is sent as typed, key order included.
      const document = draft.value as PolicyDocumentContract;
      const saved = await call(() =>
        v1
          .policies({ policyId: props.policy.id })
          .versions.post({ document, expectedVersion: props.policy.currentVersion })
      );
      toast.show(`Version ${saved.currentVersion} enregistrée.`);
      emit("saved", saved);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "POLICY_VERSION_CONFLICT") {
        conflict.value = await call(() => v1.policies({ policyId: props.policy.id }).get()).catch(() => null);
        saveError.value = conflict.value ? "" : problemMessage(apiError.code);
      } else if (apiError.code === "POLICY_INVALID" || apiError.code === "VALIDATION_ERROR") {
        serverIssues.value = apiError.issues.map(issue => ({
          path: issue.path,
          code: issue.code,
          message: issue.message,
        }));
        serverChecked.value = draftKey.value;
        saveError.value = problemMessage("POLICY_INVALID");
      } else {
        saveError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
      }
    } finally {
      saving.value = false;
    }
  }

  function discard() {
    load(props.policy.document);
    saveError.value = "";
  }

  function reloadFromServer() {
    if (!conflict.value) return;
    const latest = conflict.value;
    conflict.value = null;
    emit("saved", latest);
    load(latest.document);
  }

  load(props.policy.document);
  const statementIssues = (index: number) => issues.value.filter(issue => issue.location.statement === index);
  const documentIssues = computed(() => issues.value.filter(issue => issue.location.statement === undefined));
</script>

<template>
  <div class="grid gap-5">
    <UiAlert v-if="catalogEmpty" tone="warning" title="Catalogue vide">
      Le propriétaire du service doit déclarer des actions avant que cette policy puisse être enregistrée.
    </UiAlert>

    <UiAlert v-if="conflict" tone="warning" title="Quelqu'un a modifié cette policy" live="alert">
      La version {{ conflict.currentVersion }} a été enregistrée pendant votre modification. Comparez puis rechargez :
      vos changements non enregistrés seront perdus.
      <PolicyDiffView
        class="mt-3"
        :before="formatDocument(conflict.document)"
        :after="formatDocument(draft)"
        :before-label="`Version serveur ${conflict.currentVersion}`"
        after-label="Votre brouillon"
      />
      <template #actions>
        <UiButton size="sm" @click="reloadFromServer">Recharger la version {{ conflict.currentVersion }}</UiButton>
      </template>
    </UiAlert>

    <div class="flex flex-wrap items-center gap-3">
      <div
        role="radiogroup"
        aria-label="Mode d'édition"
        class="inline-flex rounded-lg border border-line bg-surface-2 p-0.5"
      >
        <button
          v-for="option in [
            { value: 'visual', label: 'Visuel' },
            { value: 'json', label: 'JSON' },
          ] as const"
          :key="option.value"
          type="button"
          role="radio"
          :aria-checked="mode === option.value"
          :disabled="option.value === 'visual' && Boolean(parseError)"
          :class="
            cn(
              'h-8 rounded-md px-3 text-sm font-medium text-ink-muted transition-colors hover:text-ink disabled:cursor-not-allowed disabled:opacity-50',
              mode === option.value && 'bg-surface text-ink shadow-[0_1px_2px_oklch(0.2_0.02_250/0.1)]'
            )
          "
          @click="switchMode(option.value)"
        >
          {{ option.label }}
        </button>
      </div>
      <p class="flex items-center gap-1.5 text-sm" aria-live="polite" data-testid="policy-validation">
        <template v-if="parseError"
          ><CircleAlert class="size-4 text-danger-ink" aria-hidden="true" /><span class="text-danger-ink">{{
            parseError
          }}</span></template
        >
        <template v-else-if="issues.length">
          <CircleAlert class="size-4 text-danger-ink" aria-hidden="true" />
          <span class="text-danger-ink">{{ issues.length }} erreur{{ issues.length > 1 ? "s" : "" }} à corriger</span>
        </template>
        <template v-else-if="checking"
          ><UiSpinner class="text-ink-subtle" /><span class="text-ink-muted">Vérification du catalogue…</span></template
        >
        <template v-else
          ><CircleCheck class="size-4 text-success-ink" aria-hidden="true" /><span class="text-ink-muted"
            >Document valide</span
          ></template
        >
      </p>
      <div v-if="!readOnly" class="flex w-full gap-2 sm:ml-auto sm:w-auto">
        <UiButton v-if="dirty" variant="ghost" :disabled="saving" @click="discard">Annuler les modifications</UiButton>
        <UiButton :loading="saving" :disabled="!canSave" class="flex-1 sm:flex-none" @click="save"
          >Enregistrer une nouvelle version</UiButton
        >
      </div>
    </div>

    <UiAlert v-if="saveError" tone="danger" live="alert">{{ saveError }}</UiAlert>

    <ul
      v-if="documentIssues.length || (mode === 'json' && issues.length)"
      class="grid gap-1 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm text-danger-ink"
      aria-label="Erreurs du document"
    >
      <li v-for="issue in mode === 'json' ? issues : documentIssues" :key="`${issue.path}-${issue.code}`">
        <span class="font-medium">{{ describeLocation(issue.location) }}</span> : {{ issueText(issue.code) }}
        <code class="ml-1 font-mono text-xs opacity-80">{{ issue.path }}</code>
      </li>
    </ul>

    <template v-if="mode === 'visual'">
      <UiAlert v-if="!model" tone="info" title="Mode visuel indisponible">
        {{ notRepresentable }} Le mode JSON reste la référence pour ce document, rien n'a été modifié.
        <template #actions
          ><UiButton size="sm" variant="secondary" @click="switchMode('json')">Ouvrir le JSON</UiButton></template
        >
      </UiAlert>
      <template v-else>
        <PolicyStatementCard
          v-for="(statement, index) in model.statements"
          :key="statement.id"
          :statement="statement"
          :index="index"
          :total="model.statements.length"
          :actions="actionOptions"
          :resources="resourceOptions"
          :issues="statementIssues(index)"
          :disabled="readOnly"
          @update="(next: StatementModel) => updateStatement(index, next)"
          @remove="removeStatement(index)"
          @move="(offset: -1 | 1) => moveStatement(index, offset)"
          @duplicate="duplicateStatement(index)"
        />
        <div v-if="!readOnly">
          <UiButton variant="secondary" @click="addStatement"
            ><Plus aria-hidden="true" /> Ajouter une instruction</UiButton
          >
        </div>
      </template>
    </template>

    <div v-else class="grid gap-1.5">
      <label for="policy-json" class="text-sm font-medium text-ink">Document JSON</label>
      <UiTextarea
        id="policy-json"
        :model-value="jsonText"
        :rows="Math.min(32, Math.max(12, jsonText.split('\n').length + 1))"
        :readonly="readOnly"
        :spellcheck="false"
        :invalid="Boolean(parseError) || issues.length > 0"
        describedby="policy-json-hint"
        class="font-mono text-[0.8125rem] leading-5"
        @update:model-value="onJsonInput"
      />
      <p id="policy-json-hint" class="text-[0.8125rem] text-ink-muted">
        Format <code class="font-mono">2026-01-01</code>. Les clés et leur ordre sont conservés tels que vous les
        écrivez.
      </p>
    </div>
  </div>
</template>
