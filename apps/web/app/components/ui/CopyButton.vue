<script setup lang="ts">
  import { Check, Copy } from "@lucide/vue";

  const props = withDefaults(defineProps<{ value: string; label?: string; size?: "sm" | "icon-sm" }>(), {
    label: "Copier",
    size: "icon-sm",
  });
  const copied = ref(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function copy() {
    try {
      await navigator.clipboard.writeText(props.value);
      copied.value = true;
      clearTimeout(timer);
      timer = setTimeout(() => (copied.value = false), 1600);
    } catch {
      copied.value = false;
    }
  }
  onBeforeUnmount(() => clearTimeout(timer));
</script>

<template>
  <UiButton
    variant="ghost"
    :size="size"
    type="button"
    :aria-label="size === 'icon-sm' ? (copied ? 'Copié' : label) : undefined"
    @click="copy"
  >
    <Check v-if="copied" class="text-success-ink" aria-hidden="true" />
    <Copy v-else aria-hidden="true" />
    <template v-if="size !== 'icon-sm'">{{ copied ? "Copié" : label }}</template>
    <span class="sr-only" aria-live="polite">{{ copied ? "Copié dans le presse-papiers" : "" }}</span>
  </UiButton>
</template>
