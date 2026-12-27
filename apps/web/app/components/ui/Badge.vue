<script setup lang="ts">
  import { cn } from "~/lib/utils";

  const props = withDefaults(
    defineProps<{ tone?: "neutral" | "accent" | "success" | "warning" | "danger" | "info"; class?: string }>(),
    { tone: "neutral" }
  );
</script>

<template>
  <span
    :class="
      cn(
        'inline-flex h-5.5 items-center gap-1 rounded-md px-1.5 text-xs font-medium whitespace-nowrap',
        props.tone === 'neutral' && 'bg-surface-3 text-ink-muted',
        props.tone === 'accent' && 'bg-accent-soft text-accent-ink',
        props.tone === 'success' && 'bg-success-soft text-success-ink',
        props.tone === 'warning' && 'bg-warning-soft text-warning-ink',
        props.tone === 'danger' && 'bg-danger-soft text-danger-ink',
        props.tone === 'info' && 'bg-info-soft text-info-ink',
        props.class
      )
    "
  >
    <slot />
  </span>
</template>
