<script setup lang="ts">
  // Conditions of one statement: operator, variable and value per row (V1 operators only). String
  // operators take one value per line; Bool takes true or false.
  import { Plus, Trash2 } from "@lucide/vue";
  import { POLICY_CONDITION_OPERATORS } from "@neotamia/permissions";
  import {
    CONDITION_VARIABLES,
    duplicateConditionIds,
    newCondition,
    withOperator,
    type ConditionOperator,
    type ConditionRow,
  } from "~/lib/policy-editor";

  const props = defineProps<{
    id: string;
    rows: readonly ConditionRow[] | undefined;
    /** Messages keyed by "operator|variable", or "" for the whole conditions block. */
    issues: ReadonlyMap<string, string>;
    disabled?: boolean;
  }>();
  const emit = defineEmits<{ update: [rows: ConditionRow[] | undefined] }>();

  const OPERATOR_LABELS: Record<ConditionOperator, string> = {
    StringEquals: "Égal à (StringEquals)",
    StringNotEquals: "Différent de (StringNotEquals)",
    StringLike: "Correspond au motif (StringLike)",
    Bool: "Booléen (Bool)",
  };
  const operatorOptions = POLICY_CONDITION_OPERATORS.map(operator => ({
    value: operator,
    label: OPERATOR_LABELS[operator],
  }));
  const duplicates = computed(() => duplicateConditionIds(props.rows ?? []));

  function variableOptions(current: string) {
    const known: string[] = CONDITION_VARIABLES;
    return [...(known.includes(current) ? [] : [current]), ...known].map(value => ({ value, label: value }));
  }

  function replace(index: number, row: ConditionRow) {
    const next = [...(props.rows ?? [])];
    next[index] = row;
    emit("update", next);
  }
  function remove(index: number) {
    const next = (props.rows ?? []).filter((_, position) => position !== index);
    emit("update", next.length ? next : undefined);
  }
  function add() {
    emit("update", [...(props.rows ?? []), newCondition()]);
  }
  function setValues(index: number, row: ConditionRow, text: string) {
    if (row.value.kind !== "strings") return;
    replace(index, { ...row, value: { kind: "strings", values: text.split("\n"), single: row.value.single } });
  }
</script>

<template>
  <fieldset class="grid gap-2">
    <legend class="mb-1.5 text-sm font-medium text-ink">Conditions</legend>
    <p v-if="!rows || rows.length === 0" class="text-[0.8125rem] text-ink-muted">
      Aucune condition : l'instruction s'applique dès que l'action et la ressource correspondent.
    </p>
    <div
      v-for="(row, index) in rows ?? []"
      :key="row.id"
      class="grid gap-2 rounded-lg border border-line bg-surface-2/60 p-2.5 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_minmax(0,1.2fr)_auto] sm:items-start"
    >
      <div>
        <label :for="`${id}-${row.id}-operator`" class="sr-only">Opérateur de la condition {{ index + 1 }}</label>
        <UiSelect
          :id="`${id}-${row.id}-operator`"
          :model-value="row.operator"
          :options="operatorOptions"
          :disabled="disabled"
          @update:model-value="value => replace(index, withOperator(row, value as ConditionOperator))"
        />
      </div>
      <div>
        <label :for="`${id}-${row.id}-variable`" class="sr-only">Variable de la condition {{ index + 1 }}</label>
        <UiSelect
          :id="`${id}-${row.id}-variable`"
          :model-value="row.variable"
          :options="variableOptions(row.variable)"
          :disabled="disabled"
          :invalid="issues.has(`${row.operator}|${row.variable}`) || duplicates.has(row.id)"
          @update:model-value="value => replace(index, { ...row, variable: value })"
        />
      </div>
      <div>
        <label :for="`${id}-${row.id}-value`" class="sr-only">Valeur de la condition {{ index + 1 }}</label>
        <UiSelect
          v-if="row.value.kind === 'boolean'"
          :id="`${id}-${row.id}-value`"
          :model-value="String(row.value.value)"
          :options="[
            { value: 'true', label: 'Vrai' },
            { value: 'false', label: 'Faux' },
          ]"
          :disabled="disabled"
          @update:model-value="value => replace(index, { ...row, value: { kind: 'boolean', value: value === 'true' } })"
        />
        <UiTextarea
          v-else
          :id="`${id}-${row.id}-value`"
          :model-value="row.value.values.join('\n')"
          :rows="Math.min(4, Math.max(1, row.value.values.length))"
          :disabled="disabled"
          :spellcheck="false"
          :invalid="issues.has(`${row.operator}|${row.variable}`)"
          :describedby="`${id}-values-hint`"
          class="min-h-10 py-2 font-mono"
          @update:model-value="value => setValues(index, row, value)"
        />
      </div>
      <UiButton
        v-if="!disabled"
        type="button"
        variant="ghost"
        size="icon"
        :aria-label="`Supprimer la condition ${index + 1}`"
        @click="remove(index)"
      >
        <Trash2 aria-hidden="true" />
      </UiButton>
      <p
        v-if="issues.has(`${row.operator}|${row.variable}`)"
        class="text-[0.8125rem] font-medium text-danger-ink sm:col-span-4"
      >
        {{ row.variable }} {{ issues.get(`${row.operator}|${row.variable}`) }}
      </p>
      <p v-else-if="duplicates.has(row.id)" class="text-[0.8125rem] font-medium text-danger-ink sm:col-span-4">
        Cette variable est déjà utilisée avec le même opérateur : une seule valeur sera gardée.
      </p>
    </div>
    <p v-if="issues.has('')" class="text-[0.8125rem] font-medium text-danger-ink">
      Les conditions {{ issues.get("") }}
    </p>
    <p
      v-if="rows?.some(row => row.value.kind === 'strings')"
      :id="`${id}-values-hint`"
      class="text-[0.8125rem] text-ink-muted"
    >
      Une valeur par ligne. Avec StringLike, <code class="font-mono">*</code> et <code class="font-mono">?</code> sont
      des jokers.
    </p>
    <div v-if="!disabled">
      <UiButton type="button" variant="ghost" size="sm" @click="add"
        ><Plus aria-hidden="true" /> Ajouter une condition</UiButton
      >
    </div>
  </fieldset>
</template>
