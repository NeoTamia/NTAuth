<script setup lang="ts">
  // Placeholder from the socle: lot L6 builds 5.5. The API enforces the platform role and the MFA
  // elevation on every admin call; this page only needs a session to render.
  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Administration | NTAuth" });
</script>

<template>
  <section>
    <h1 class="text-2xl font-bold tracking-tight text-slate-950">Administration</h1>
    <p class="mt-3 text-sm text-slate-600">Les écrans d'administration arrivent avec le lot frontend.</p>
  </section>
</template>
