<script setup lang="ts">
  defineProps<{ hasMore: boolean; loading: boolean; error?: unknown; count: number }>();
  defineEmits<{ more: [] }>();
</script>

<template>
  <div class="flex flex-col items-center gap-2 py-4">
    <p v-if="error" class="text-sm text-danger-ink" role="alert">Impossible de charger la suite. Réessayez.</p>
    <UiButton v-if="hasMore" variant="secondary" size="sm" :loading="loading" @click="$emit('more')"
      >Charger plus</UiButton
    >
    <p v-else-if="count > 0" class="text-xs text-ink-subtle">
      {{ count }} élément{{ count > 1 ? "s" : "" }} affiché{{ count > 1 ? "s" : "" }}
    </p>
  </div>
</template>
