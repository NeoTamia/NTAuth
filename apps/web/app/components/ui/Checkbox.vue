<script setup lang="ts">
  defineProps<{ id?: string; disabled?: boolean; describedby?: string; value?: string }>();
  const model = defineModel<boolean | string[]>({ default: false });
</script>

<template>
  <input
    :id="id"
    v-model="model"
    type="checkbox"
    :value="value"
    :disabled="disabled"
    :aria-describedby="describedby"
    class="size-4 shrink-0 rounded border-line-strong accent-(--accent) disabled:cursor-not-allowed"
  />
</template>
