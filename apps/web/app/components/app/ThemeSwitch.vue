<script setup lang="ts">
  import { Monitor, Moon, Sun } from "@lucide/vue";
  import type { ThemeChoice } from "~/composables/useTheme";
  import { cn } from "~/lib/utils";

  const { choice } = useTheme();
  const options: { value: ThemeChoice; label: string; icon: typeof Sun }[] = [
    { value: "light", label: "Clair", icon: Sun },
    { value: "dark", label: "Sombre", icon: Moon },
    { value: "system", label: "Système", icon: Monitor },
  ];
</script>

<template>
  <div role="radiogroup" aria-label="Apparence" class="inline-flex rounded-lg border border-line bg-surface-2 p-0.5">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      role="radio"
      :aria-checked="choice === option.value"
      :aria-label="option.label"
      :title="option.label"
      :class="
        cn(
          'inline-flex size-7 items-center justify-center rounded-md text-ink-subtle transition-colors hover:text-ink',
          choice === option.value && 'bg-surface text-ink shadow-[0_1px_2px_oklch(0.2_0.02_250/0.1)]'
        )
      "
      @click="choice = option.value"
    >
      <component :is="option.icon" class="size-3.5" aria-hidden="true" />
    </button>
  </div>
</template>
