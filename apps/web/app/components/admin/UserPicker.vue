<script setup lang="ts">
  // Picks one user by searching name or email (platform admin only: GET /api/v1/users).
  import type { UserSummary } from "@neotamia/ntauth-contracts";
  import { Check } from "@lucide/vue";
  import { cn } from "~/lib/utils";

  const props = defineProps<{ id: string; label: string; error?: string }>();
  const model = defineModel<string>({ default: "" });
  const { v1, call } = useApi();
  const query = ref("");
  const results = ref<UserSummary[]>([]);
  const loading = ref(false);
  const failed = ref(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function search() {
    loading.value = true;
    failed.value = false;
    try {
      const page = await call(() => v1.users.get({ query: { query: query.value.trim(), status: "active", limit: 8 } }));
      results.value = page.items;
    } catch {
      failed.value = true;
    } finally {
      loading.value = false;
    }
  }

  watch(query, () => {
    clearTimeout(timer);
    timer = setTimeout(search, 250);
  });
  onMounted(search);
  onBeforeUnmount(() => clearTimeout(timer));
</script>

<template>
  <fieldset :aria-describedby="props.error ? `${props.id}-error` : undefined">
    <legend class="mb-1.5 text-sm font-medium text-ink">{{ props.label }}</legend>
    <label :for="`${props.id}-search`" class="sr-only">Rechercher un utilisateur</label>
    <UiInput
      :id="`${props.id}-search`"
      v-model="query"
      type="search"
      placeholder="Rechercher par nom ou email"
      autocomplete="off"
    />
    <div class="mt-2 max-h-56 overflow-y-auto rounded-lg border border-line" :aria-busy="loading">
      <p v-if="failed" class="px-3 py-3 text-sm text-danger-ink">La recherche a échoué. Réessayez.</p>
      <p v-else-if="!loading && results.length === 0" class="px-3 py-3 text-sm text-ink-muted">
        Aucun utilisateur actif ne correspond.
      </p>
      <label
        v-for="user in results"
        :key="user.id"
        :class="
          cn(
            'flex cursor-pointer items-center gap-3 border-b border-line px-3 py-2.5 last:border-b-0 has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-accent',
            model === user.id ? 'bg-accent-soft' : 'hover:bg-surface-2'
          )
        "
      >
        <input v-model="model" type="radio" :name="props.id" :value="user.id" class="sr-only" />
        <span class="min-w-0 flex-1">
          <span class="block truncate text-sm font-medium text-ink">{{ user.name }}</span>
          <span class="block truncate text-[0.8125rem] text-ink-muted">{{ user.email }}</span>
        </span>
        <Check v-if="model === user.id" class="size-4 shrink-0 text-accent-ink" aria-hidden="true" />
      </label>
    </div>
    <p
      v-if="props.error"
      :id="`${props.id}-error`"
      class="mt-1.5 text-[0.8125rem] font-medium text-danger-ink"
      aria-live="polite"
    >
      {{ props.error }}
    </p>
  </fieldset>
</template>
