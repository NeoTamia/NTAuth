<script setup lang="ts">
  // Label, hint and error of one form control. The slot receives the ids to wire aria-describedby,
  // and the error is announced politely when it appears.
  import { cn } from "~/lib/utils";

  const props = defineProps<{
    id: string;
    label: string;
    hint?: string;
    error?: string;
    optional?: boolean;
    class?: string;
  }>();

  const describedby = computed(
    () =>
      [props.hint ? `${props.id}-hint` : "", props.error ? `${props.id}-error` : ""].filter(Boolean).join(" ") ||
      undefined
  );
</script>

<template>
  <div :class="cn('grid gap-1.5', props.class)">
    <div class="flex items-baseline justify-between gap-3">
      <label :for="id" class="text-sm font-medium text-ink">{{ label }}</label>
      <span v-if="optional" class="text-xs text-ink-subtle">Facultatif</span>
      <slot name="label-end" />
    </div>
    <slot :describedby="describedby" :invalid="Boolean(error)" />
    <p v-if="hint" :id="`${id}-hint`" class="text-[0.8125rem] leading-5 text-ink-muted">{{ hint }}</p>
    <p
      v-if="error"
      :id="`${id}-error`"
      class="text-[0.8125rem] leading-5 font-medium text-danger-ink"
      aria-live="polite"
    >
      {{ error }}
    </p>
  </div>
</template>
