<script setup lang="ts">
  import type { NuxtError } from "#app";

  const props = defineProps<{ error: NuxtError }>();
  const notFound = computed(() => props.error.statusCode === 404);
  useHead({ title: notFound.value ? "Page introuvable · NTAuth" : "Erreur · NTAuth" });
</script>

<template>
  <div class="flex min-h-dvh flex-col">
    <header class="mx-auto w-full max-w-3xl px-5 pt-8 sm:px-8"><AppBrandMark to="/" /></header>
    <main class="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-5 py-12 sm:px-8">
      <p class="mb-3 font-mono text-sm text-ink-subtle tabular-nums">{{ error.statusCode }}</p>
      <h1 class="text-3xl font-semibold tracking-[-0.025em] text-balance text-ink sm:text-4xl">
        {{ notFound ? "Cette page n'existe pas." : "Une erreur est survenue." }}
      </h1>
      <p class="mt-3 max-w-md text-sm leading-6 text-ink-muted">
        {{ notFound ? "L'adresse est peut-être mal saisie, ou la page a été déplacée." : "Réessayez dans un instant." }}
      </p>
      <div class="mt-8">
        <UiButton @click="clearError({ redirect: '/' })">Revenir à l'accueil</UiButton>
      </div>
    </main>
  </div>
</template>
