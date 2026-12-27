<script setup lang="ts">
  // Authenticated frame: top bar (brand, elevation, account menu), side navigation on large screens
  // and a sheet on small ones. The PA enrollment banner stays until MFA is verified (spec 5.3).
  import { ChevronDown, Menu as MenuIcon, X } from "@lucide/vue";
  import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle } from "reka-ui";
  import type { MenuItem } from "~/lib/ui";

  const { me, isPlatformAdmin } = useMe();
  const { groups, isActive } = useNavigation();
  const auth = useAuthSession();
  const route = useRoute();
  const mobileOpen = ref(false);
  watch(
    () => route.fullPath,
    () => (mobileOpen.value = false)
  );

  async function signOut() {
    await auth.signOut().catch(() => undefined);
    clearNuxtData();
    await navigateTo("/signed-out");
  }

  const menu = computed<MenuItem[]>(() => [
    { label: "Mon profil", onSelect: () => navigateTo("/account") },
    { label: "Sécurité", onSelect: () => navigateTo("/account/security") },
    { label: "Se déconnecter", onSelect: signOut, separatorBefore: true },
  ]);

  const needsMfa = computed(
    () => isPlatformAdmin.value && me.value?.mfa.state !== "verified" && !route.path.startsWith("/account/security/mfa")
  );
  const initials = computed(() =>
    (me.value?.name ?? "")
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map(part => part[0]?.toUpperCase())
      .join("")
  );
</script>

<template>
  <div class="min-h-dvh">
    <a
      href="#main"
      class="sr-only z-50 rounded-md bg-surface px-3 py-2 text-sm focus:not-sr-only focus:fixed focus:top-3 focus:left-3"
      >Aller au contenu</a
    >
    <header class="sticky top-0 z-40 border-b border-line bg-canvas/90 backdrop-blur-sm">
      <div class="mx-auto flex h-14 max-w-7xl items-center gap-3 px-4 sm:px-6">
        <UiButton
          variant="ghost"
          size="icon"
          class="-ml-2 lg:hidden"
          aria-label="Ouvrir la navigation"
          :aria-expanded="mobileOpen"
          @click="mobileOpen = true"
        >
          <MenuIcon aria-hidden="true" />
        </UiButton>
        <AppBrandMark to="/account" />
        <div class="ml-auto flex items-center gap-2">
          <div class="hidden sm:block"><AppElevationBadge /></div>
          <UiMenu v-if="me" :items="menu">
            <button
              type="button"
              class="flex h-9 items-center gap-2 rounded-lg pr-1.5 pl-1 text-sm text-ink hover:bg-surface-2"
              data-testid="account-menu"
            >
              <span
                class="flex size-7 items-center justify-center rounded-full bg-surface-3 text-xs font-semibold text-ink-muted"
                aria-hidden="true"
                >{{ initials }}</span
              >
              <span class="hidden max-w-40 truncate sm:inline">{{ me.name }}</span>
              <span class="sr-only sm:hidden">Menu du compte de {{ me.name }}</span>
              <ChevronDown class="size-4 text-ink-subtle" aria-hidden="true" />
            </button>
          </UiMenu>
          <UiButton v-else variant="ghost" @click="signOut">Se déconnecter</UiButton>
        </div>
      </div>
    </header>

    <div class="mx-auto flex max-w-7xl gap-8 px-4 sm:px-6">
      <aside class="hidden w-56 shrink-0 lg:block">
        <div class="sticky top-14 flex max-h-[calc(100dvh-3.5rem)] flex-col justify-between gap-6 overflow-y-auto py-8">
          <AppNavList :groups="groups" :is-active="isActive" />
          <AppThemeSwitch class="self-start" />
        </div>
      </aside>
      <main id="main" class="min-w-0 flex-1 py-6 sm:py-8">
        <div class="mb-4 empty:hidden sm:hidden"><AppElevationBadge /></div>
        <UiAlert v-if="needsMfa" tone="warning" title="Double authentification obligatoire" class="mb-6">
          Les administrateurs de la plateforme doivent activer la double authentification avant toute action
          d'administration.
          <template #actions>
            <UiButton as-child size="sm" variant="secondary">
              <NuxtLink to="/account/security/mfa">Activer maintenant</NuxtLink>
            </UiButton>
          </template>
        </UiAlert>
        <slot />
      </main>
    </div>

    <DialogRoot v-model:open="mobileOpen">
      <DialogPortal>
        <DialogOverlay class="fixed inset-0 z-50 bg-[oklch(0.15_0.02_250/0.45)] lg:hidden" />
        <DialogContent
          class="fixed inset-y-0 left-0 z-50 flex w-[min(20rem,85vw)] flex-col gap-6 overflow-y-auto border-r border-line bg-canvas p-4 shadow-raised [animation:ntauth-fade_150ms_ease-out] focus:outline-none lg:hidden"
        >
          <div class="flex items-center justify-between">
            <DialogTitle class="sr-only">Navigation</DialogTitle>
            <AppBrandMark />
            <UiButton variant="ghost" size="icon-sm" aria-label="Fermer la navigation" @click="mobileOpen = false">
              <X aria-hidden="true" />
            </UiButton>
          </div>
          <AppNavList :groups="groups" :is-active="isActive" @navigate="mobileOpen = false" />
          <AppThemeSwitch class="mt-auto self-start" />
        </DialogContent>
      </DialogPortal>
    </DialogRoot>
  </div>
</template>
