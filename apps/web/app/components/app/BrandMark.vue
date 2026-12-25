<script setup lang="ts">
  // Wordmark: a keyhole cut in a rounded square, drawn once in the accent color.
  withDefaults(defineProps<{ to?: string; label?: string }>(), { to: undefined, label: undefined });
  const link = resolveComponent("NuxtLink");
</script>

<template>
  <component :is="to ? link : 'span'" :to="to" class="inline-flex items-center gap-2 rounded-md text-ink">
    <svg viewBox="0 0 24 24" class="size-6 shrink-0" aria-hidden="true" focusable="false">
      <rect x="1" y="1" width="22" height="22" rx="6" fill="var(--accent)" />
      <circle cx="12" cy="10" r="3.25" fill="var(--on-accent)" />
      <path d="M10.6 12.2h2.8l1.1 5.3h-5z" fill="var(--on-accent)" />
    </svg>
    <span class="text-[0.9375rem] font-semibold tracking-[-0.01em]">NTAuth</span>
    <span v-if="label" class="text-[0.9375rem] font-normal text-ink-muted">{{ label }}</span>
  </component>
</template>
