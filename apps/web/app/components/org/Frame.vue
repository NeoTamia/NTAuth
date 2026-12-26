<script setup lang="ts">
  // Header and section navigation of every /orgs/:orgId page, with the suspended banner (spec 5.4).
  import { organizationNav } from "~/composables/useNavigation";
  import { ORGANIZATION_STATUS } from "~/lib/labels";
  import { cn } from "~/lib/utils";

  const props = defineProps<{ orgId: string; title?: string; description?: string }>();
  const route = useRoute();
  const { organization, error, refresh, readOnly } = useOrganization(() => props.orgId);
  const nav = computed(() => organizationNav(props.orgId));
  const isActive = (to: string, exact?: boolean) =>
    exact ? route.path === to : route.path === to || route.path.startsWith(`${to}/`);
</script>

<template>
  <div>
    <AppErrorState v-if="error && !organization" :error="error" :retry="refresh" />
    <template v-else>
      <div class="mb-6">
        <NuxtLink to="/orgs" class="text-sm text-ink-muted hover:text-ink">Organisations</NuxtLink>
        <div class="mt-1 flex flex-wrap items-center gap-2">
          <UiSkeleton v-if="!organization" class="h-7 w-48" />
          <template v-else>
            <p class="text-2xl font-semibold tracking-[-0.02em] text-ink" data-testid="org-name">
              {{ organization.name }}
            </p>
            <UiBadge :tone="ORGANIZATION_STATUS[organization.status].tone">
              {{ ORGANIZATION_STATUS[organization.status].label }}
            </UiBadge>
            <span class="font-mono text-xs text-ink-subtle">{{ organization.slug }}</span>
          </template>
        </div>
        <nav
          aria-label="Sections de l'organisation"
          class="mt-4 -mx-1 flex gap-1 overflow-x-auto border-b border-line px-1"
        >
          <NuxtLink
            v-for="item in nav"
            :key="item.to"
            :to="item.to"
            :aria-current="isActive(item.to, item.exact) ? 'page' : undefined"
            :class="
              cn(
                '-mb-px inline-flex h-10 shrink-0 items-center border-b-2 px-2.5 text-sm font-medium whitespace-nowrap transition-colors',
                isActive(item.to, item.exact)
                  ? 'border-accent text-ink'
                  : 'border-transparent text-ink-muted hover:text-ink'
              )
            "
          >
            {{ item.label }}
          </NuxtLink>
        </nav>
      </div>
      <UiAlert v-if="organization?.status === 'suspended'" tone="warning" title="Organisation suspendue" class="mb-6">
        {{
          readOnly
            ? "Ses membres ne peuvent plus se connecter aux applications. Les actions sont désactivées : seul un administrateur de la plateforme peut la réactiver."
            : "Ses membres ne peuvent plus se connecter aux applications. En tant qu'administrateur de la plateforme, vous pouvez encore agir."
        }}
      </UiAlert>
      <AppPageHeader v-if="title" :title="title" :description="description">
        <template v-if="$slots.actions" #actions><slot name="actions" /></template>
      </AppPageHeader>
      <slot :organization="organization" :read-only="readOnly" />
    </template>
  </div>
</template>
