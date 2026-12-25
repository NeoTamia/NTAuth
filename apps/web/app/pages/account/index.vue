<script setup lang="ts">
  // Placeholder from the socle: lot L6 builds 5.3 on GET /api/v1/me (lot L1).
  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Mon compte | NTAuth" });
  const session = await useAuthSession().getSession();
</script>

<template>
  <section>
    <h1 class="text-2xl font-bold tracking-tight text-slate-950">Mon compte</h1>
    <dl v-if="session" class="mt-6 grid gap-2 text-sm">
      <div>
        <dt class="font-medium text-slate-800">Nom</dt>
        <dd class="text-slate-600" data-testid="account-name">{{ session.user.name }}</dd>
      </div>
      <div>
        <dt class="font-medium text-slate-800">Email</dt>
        <dd class="text-slate-600">{{ session.user.email }}</dd>
      </div>
    </dl>
  </section>
</template>
