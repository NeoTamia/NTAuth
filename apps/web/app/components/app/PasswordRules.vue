<script setup lang="ts">
  // Visible password rules (12 to 128 characters, spec 1.2), checked as the user types.
  import { Check, Circle } from "@lucide/vue";

  const props = defineProps<{ id: string; password: string; confirmation?: string }>();
  const rules = computed(() => [
    { label: "Au moins 12 caractères", ok: props.password.length >= 12 },
    { label: "128 caractères au plus", ok: props.password.length > 0 && props.password.length <= 128 },
    ...(props.confirmation === undefined
      ? []
      : [
          {
            label: "Les deux mots de passe sont identiques",
            ok: props.password.length > 0 && props.password === props.confirmation,
          },
        ]),
  ]);
</script>

<template>
  <ul :id="id" class="grid gap-1 text-[0.8125rem] leading-5" aria-label="Règles du mot de passe">
    <li
      v-for="rule in rules"
      :key="rule.label"
      :class="['flex items-center gap-2', rule.ok ? 'text-success-ink' : 'text-ink-muted']"
    >
      <Check v-if="rule.ok" class="size-3.5" aria-hidden="true" />
      <Circle v-else class="size-3.5" aria-hidden="true" />
      {{ rule.label }}
      <span class="sr-only">{{ rule.ok ? "(respectée)" : "(non respectée)" }}</span>
    </li>
  </ul>
</template>
