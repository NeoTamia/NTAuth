<script setup lang="ts">
  import type { Component } from "vue";

  defineProps<{ title: string; description?: string; icon?: Component }>();
</script>

<template>
  <div class="flex flex-col items-center px-4 py-10 text-center">
    <div v-if="icon" class="mb-3 flex size-10 items-center justify-center rounded-full bg-surface-2 text-ink-subtle">
      <component :is="icon" class="size-5" aria-hidden="true" />
    </div>
    <p class="text-sm font-semibold text-ink">{{ title }}</p>
    <p v-if="description" class="mt-1 max-w-sm text-sm leading-6 text-pretty text-ink-muted">{{ description }}</p>
    <div v-if="$slots.default" class="mt-4 flex flex-wrap justify-center gap-2"><slot /></div>
  </div>
</template>
