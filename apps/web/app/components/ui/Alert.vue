<script setup lang="ts">
  import { CircleAlert, CircleCheck, Info, TriangleAlert } from "@lucide/vue";
  import { cn } from "~/lib/utils";

  const props = withDefaults(
    defineProps<{
      tone?: "info" | "success" | "warning" | "danger";
      title?: string;
      /** `alert` interrupts screen readers; use it for errors that block the task. */
      live?: "alert" | "status" | "none";
      class?: string;
    }>(),
    { tone: "info", live: "none" }
  );

  const icon = computed(
    () => ({ info: Info, success: CircleCheck, warning: TriangleAlert, danger: CircleAlert })[props.tone]
  );
</script>

<template>
  <div
    :role="live === 'none' ? undefined : live"
    :class="
      cn(
        'flex gap-3 rounded-lg border px-3.5 py-3 text-sm leading-5',
        tone === 'info' && 'border-info-ink/20 bg-info-soft text-info-ink',
        tone === 'success' && 'border-success-ink/20 bg-success-soft text-success-ink',
        tone === 'warning' && 'border-warning-line bg-warning-soft text-warning-ink',
        tone === 'danger' && 'border-danger-ink/25 bg-danger-soft text-danger-ink',
        props.class
      )
    "
  >
    <component :is="icon" class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
    <div class="min-w-0 flex-1">
      <p v-if="title" class="font-semibold">{{ title }}</p>
      <div :class="title ? 'mt-0.5' : ''"><slot /></div>
      <div v-if="$slots.actions" class="mt-2.5 flex flex-wrap gap-2"><slot name="actions" /></div>
    </div>
  </div>
</template>
