<script setup lang="ts">
  definePageMeta({ layout: "public" });
  useHead({ title: "Déconnexion | NTAuth" });
</script>

<template>
  <section>
    <h1 class="text-2xl font-bold tracking-tight text-slate-950">Vous êtes déconnecté</h1>
    <p class="mt-3 text-sm text-slate-600">Votre session NTAuth est fermée.</p>
    <NuxtLink to="/sign-in" class="mt-6 inline-block text-sm font-semibold text-slate-950 underline"
      >Se reconnecter</NuxtLink
    >
  </section>
</template>
