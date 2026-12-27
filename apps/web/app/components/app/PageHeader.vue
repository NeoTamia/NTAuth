<script setup lang="ts">
  import { ChevronLeft } from "@lucide/vue";

  defineProps<{ title: string; description?: string; back?: { to: string; label: string } }>();
</script>

<template>
  <header class="mb-6 sm:mb-8">
    <NuxtLink
      v-if="back"
      :to="back.to"
      class="mb-3 inline-flex items-center gap-1 rounded-sm text-sm text-ink-muted hover:text-ink"
    >
      <ChevronLeft class="size-4" aria-hidden="true" />
      {{ back.label }}
    </NuxtLink>
    <div class="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div class="min-w-0">
        <div class="flex flex-wrap items-center gap-2">
          <h1 class="text-2xl font-semibold tracking-[-0.02em] text-balance text-ink">{{ title }}</h1>
          <slot name="badges" />
        </div>
        <p v-if="description" class="mt-1.5 max-w-2xl text-sm leading-6 text-pretty text-ink-muted">
          {{ description }}
        </p>
      </div>
      <div v-if="$slots.actions" class="flex shrink-0 flex-wrap gap-2"><slot name="actions" /></div>
    </div>
  </header>
</template>
