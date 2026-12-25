<script setup lang="ts">
  // A titled block of a page: a bordered surface on desktop, flush on small screens.
  import { cn } from "~/lib/utils";

  defineProps<{ title?: string; description?: string; class?: string; flush?: boolean }>();
</script>

<template>
  <section :class="cn('rounded-xl border border-line bg-surface', $props.class)">
    <header
      v-if="title || $slots.actions"
      class="flex flex-wrap items-start justify-between gap-3 px-4 pt-4 sm:px-5 sm:pt-5"
    >
      <div class="min-w-0">
        <h2 v-if="title" class="text-[0.9375rem] font-semibold text-ink">{{ title }}</h2>
        <p v-if="description" class="mt-1 text-sm leading-6 text-ink-muted">{{ description }}</p>
      </div>
      <div v-if="$slots.actions" class="flex flex-wrap gap-2"><slot name="actions" /></div>
    </header>
    <div :class="flush ? 'mt-4' : 'p-4 sm:p-5'"><slot /></div>
  </section>
</template>
