<script setup lang="ts">
  const session = await useAuthSession().getSession();
  async function signOut() {
    await useAuthSession()
      .signOut()
      .catch(() => undefined);
    await navigateTo("/signed-out");
  }
</script>

<template>
  <div class="min-h-screen">
    <header class="border-b border-slate-200 bg-white">
      <div class="mx-auto flex h-14 max-w-5xl items-center justify-between px-5">
        <NuxtLink to="/admin" class="text-sm font-semibold text-slate-950">NTAuth · Administration</NuxtLink>
        <div class="flex items-center gap-3 text-sm text-slate-600">
          <span v-if="session">{{ session.user.name }}</span>
          <UiButton variant="ghost" @click="signOut">Se déconnecter</UiButton>
        </div>
      </div>
    </header>
    <main class="mx-auto max-w-5xl px-5 py-10"><slot /></main>
  </div>
</template>
