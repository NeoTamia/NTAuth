<script setup lang="ts">
  // One statement of the visual mode: effect, optional sid, actions, resources and conditions, with
  // the validation issues of this statement shown next to their field.
  import { EllipsisVertical } from "@lucide/vue";
  import {
    issueText,
    type ConditionRow,
    type IssueLocation,
    type LocatedIssue,
    type StatementModel,
  } from "~/lib/policy-editor";
  import type { MenuItem } from "~/lib/ui";
  import { cn } from "~/lib/utils";

  const props = defineProps<{
    statement: StatementModel;
    index: number;
    total: number;
    actions: readonly { identifier: string; description: string | null }[];
    resources: readonly { identifier: string; description: string | null }[];
    issues: readonly LocatedIssue[];
    disabled?: boolean;
  }>();
  const emit = defineEmits<{
    update: [statement: StatementModel];
    remove: [];
    move: [offset: -1 | 1];
    duplicate: [];
  }>();

  const base = computed(() => `statement-${props.statement.id}`);
  const fieldIssue = (field: IssueLocation["field"]) =>
    props.issues.find(
      issue => issue.location.field === field && issue.location.index === undefined && !issue.location.operator
    );
  const indexIssues = (field: "actions" | "resources") =>
    new Map(
      props.issues
        .filter(issue => issue.location.field === field && issue.location.index !== undefined)
        .map(issue => [issue.location.index as number, issueText(issue.code)])
    );
  const conditionIssues = computed(
    () =>
      new Map(
        props.issues
          .filter(issue => issue.location.field === "conditions")
          .map(issue => [
            issue.location.operator ? `${issue.location.operator}|${issue.location.variable ?? ""}` : "",
            issueText(issue.code),
          ])
      )
  );
  const general = computed(() => props.issues.filter(issue => !issue.location.field));

  function patch(values: Partial<StatementModel>) {
    emit("update", { ...props.statement, ...values });
  }

  const menu = computed<MenuItem[]>(() => [
    { label: "Monter", onSelect: () => emit("move", -1), disabled: props.index === 0 },
    { label: "Descendre", onSelect: () => emit("move", 1), disabled: props.index === props.total - 1 },
    { label: "Dupliquer", onSelect: () => emit("duplicate") },
    {
      label: "Supprimer l'instruction",
      onSelect: () => emit("remove"),
      tone: "danger",
      separatorBefore: true,
      disabled: props.total === 1,
    },
  ]);
</script>

<template>
  <article
    :class="cn('rounded-xl border bg-surface', issues.length ? 'border-danger/40' : 'border-line')"
    :aria-labelledby="`${base}-title`"
    :data-testid="`statement-${index}`"
  >
    <header class="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 sm:px-5">
      <h3 :id="`${base}-title`" class="text-sm font-semibold text-ink">Instruction {{ index + 1 }}</h3>
      <div
        role="radiogroup"
        :aria-label="`Effet de l'instruction ${index + 1}`"
        class="inline-flex rounded-lg border border-line bg-surface-2 p-0.5"
      >
        <button
          v-for="option in [
            { value: 'Allow', label: 'Autoriser' },
            { value: 'Deny', label: 'Refuser' },
          ] as const"
          :key="option.value"
          type="button"
          role="radio"
          :aria-checked="statement.effect === option.value"
          :disabled="disabled"
          :class="
            cn(
              'h-7 rounded-md px-2.5 text-xs font-medium text-ink-muted transition-colors disabled:cursor-not-allowed',
              statement.effect === option.value && option.value === 'Allow' && 'bg-success-soft text-success-ink',
              statement.effect === option.value && option.value === 'Deny' && 'bg-danger-soft text-danger-ink'
            )
          "
          @click="patch({ effect: option.value })"
        >
          {{ option.label }}
        </button>
      </div>
      <div class="ml-auto">
        <UiMenu v-if="!disabled" :items="menu">
          <UiButton variant="ghost" size="icon-sm" :aria-label="`Actions de l'instruction ${index + 1}`">
            <EllipsisVertical aria-hidden="true" />
          </UiButton>
        </UiMenu>
      </div>
    </header>
    <div class="grid gap-5 p-4 sm:p-5">
      <UiAlert v-for="issue in general" :key="issue.code" tone="danger"
        >L'instruction {{ issueText(issue.code) }}</UiAlert
      >
      <UiField
        :id="`${base}-sid`"
        label="Identifiant (sid)"
        optional
        hint="Lettres, chiffres, tirets et soulignés. Utile pour retrouver l'instruction dans l'audit."
        :error="fieldIssue('sid') ? `L'identifiant ${issueText(fieldIssue('sid')?.code ?? '')}` : undefined"
        class="max-w-sm"
      >
        <template #default="{ describedby, invalid }">
          <UiInput
            :id="`${base}-sid`"
            :model-value="statement.sid ?? ''"
            :disabled="disabled"
            :invalid="invalid"
            :describedby="describedby"
            :spellcheck="false"
            autocapitalize="off"
            maxlength="64"
            class="font-mono"
            @update:model-value="value => patch({ sid: value === '' ? undefined : value })"
          />
        </template>
      </UiField>
      <PolicyIdentifierPicker
        :id="`${base}-actions`"
        label="Actions"
        :model-value="statement.actions"
        :options="actions"
        :issues="indexIssues('actions')"
        :error="
          fieldIssue('actions') ? `La liste des actions ${issueText(fieldIssue('actions')?.code ?? '')}` : undefined
        "
        :disabled="disabled"
        @update:model-value="value => patch({ actions: value })"
      />
      <PolicyIdentifierPicker
        :id="`${base}-resources`"
        label="Ressources"
        :model-value="statement.resources"
        :options="resources"
        :issues="indexIssues('resources')"
        :error="
          fieldIssue('resources')
            ? `La liste des ressources ${issueText(fieldIssue('resources')?.code ?? '')}`
            : undefined
        "
        :disabled="disabled"
        @update:model-value="value => patch({ resources: value })"
      />
      <PolicyConditionEditor
        :id="`${base}-conditions`"
        :rows="statement.conditions"
        :issues="conditionIssues"
        :disabled="disabled"
        @update="(rows: ConditionRow[] | undefined) => patch({ conditions: rows })"
      />
      <p v-if="fieldIssue('effect')" class="text-[0.8125rem] font-medium text-danger-ink">
        L'effet {{ issueText(fieldIssue("effect")?.code ?? "") }}
      </p>
    </div>
  </article>
</template>
