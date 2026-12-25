<script setup lang="ts">
  import type { NuxtError } from "#app";

  const props = defineProps<{ error: NuxtError }>();
  const notFound = computed(() => props.error.statusCode === 404);
  useHead({ title: notFound.value ? "Page introuvable | NTAuth" : "Erreur | NTAuth" });
</script>

<template>
  <main class="mx-auto flex min-h-screen w-full max-w-3xl flex-col justify-center px-5 py-12 sm:px-8">
    <p class="mb-2 text-sm font-medium tabular-nums text-slate-600">{{ error.statusCode }}</p>
    <h1 class="text-balance text-4xl font-bold tracking-[-0.03em] text-slate-950 sm:text-5xl">
      {{ notFound ? "Cette page n'existe pas." : "Une erreur est survenue." }}
    </h1>
    <p class="mt-4 max-w-md text-sm leading-6 text-slate-600">
      {{ notFound ? "L'adresse est peut-être mal saisie." : "Réessayez dans un instant." }}
    </p>
    <div class="mt-8">
      <UiButton @click="clearError({ redirect: '/' })">Revenir à l'accueil</UiButton>
    </div>
  </main>
</template>
