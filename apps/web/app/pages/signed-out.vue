<script setup lang="ts">
  import { LogOut } from "@lucide/vue";

  definePageMeta({ layout: "public" });
  useHead({ title: "Déconnexion" });
</script>

<template>
  <section role="status">
    <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-surface-2 text-ink-muted">
      <LogOut class="size-5" aria-hidden="true" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Vous êtes déconnecté</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">Votre session NTAuth est fermée sur ce navigateur.</p>
    <UiButton as-child size="lg" class="mt-6 w-full">
      <NuxtLink to="/sign-in">Se reconnecter</NuxtLink>
    </UiButton>
  </section>
</template>
