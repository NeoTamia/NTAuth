<script setup lang="ts">
  // Loading state shaped like the table it replaces (spec 5.1: no full-screen spinner).
  withDefaults(defineProps<{ rows?: number; columns?: number }>(), { rows: 5, columns: 4 });
</script>

<template>
  <div class="grid gap-0 divide-y divide-line" aria-busy="true" aria-label="Chargement">
    <div v-for="row in rows" :key="row" class="flex items-center gap-4 px-4 py-3.5 sm:px-5">
      <UiSkeleton class="size-8 shrink-0 rounded-full" />
      <div class="grid flex-1 gap-1.5">
        <UiSkeleton class="h-3.5 w-1/3" />
        <UiSkeleton class="h-3 w-1/2" />
      </div>
      <UiSkeleton v-for="column in columns - 2" :key="column" class="hidden h-3.5 w-20 sm:block" />
    </div>
  </div>
</template>
