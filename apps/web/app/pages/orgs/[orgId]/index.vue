<script setup lang="ts">
  // Organization overview (spec 5.4): active members, pending invitations, granted services and
  // the latest audit actions. Each block loads and fails on its own.
  import { ArrowRight, FileClock, Mail, Users, Waypoints } from "@lucide/vue";
  import { OUTCOME_LABELS } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const { organization } = useOrganization(orgId);
  useHead({ title: computed(() => organization.value?.name ?? "Organisation") });

  const members = useAsyncData(
    () => `org-overview-members:${orgId.value}`,
    () => call(() => v1.organizations({ orgId: orgId.value }).members.get({ query: { status: "active", limit: 100 } })),
    { server: false }
  );
  const invitations = useAsyncData(
    () => `org-overview-invitations:${orgId.value}`,
    () =>
      call(() =>
        v1.organizations({ orgId: orgId.value }).invitations.get({ query: { status: "pending", limit: 100 } })
      ),
    { server: false }
  );
  const grants = useAsyncData(
    () => `org-overview-grants:${orgId.value}`,
    () =>
      call(() =>
        v1.organizations({ orgId: orgId.value })["service-grants"].get({ query: { status: "active", limit: 100 } })
      ),
    { server: false }
  );
  const audit = useAsyncData(
    () => `org-overview-audit:${orgId.value}`,
    () => call(() => v1["audit-events"].get({ query: { organizationId: orgId.value, limit: 5 } })),
    { server: false }
  );

  const countLabel = (page: { items: unknown[]; nextCursor: string | null } | null | undefined) =>
    page ? `${page.items.length}${page.nextCursor ? "+" : ""}` : "";
  const pendingCount = computed(() => invitations.data.value?.items.filter(item => !item.expired).length ?? 0);
  const services = computed(() => {
    const counts = new Map<string, number>();
    for (const grant of grants.data.value?.items ?? []) counts.set(grant.service, (counts.get(grant.service) ?? 0) + 1);
    return [...counts.entries()]
      .map(([service, count]) => ({ service, count }))
      .toSorted((a, b) => a.service.localeCompare(b.service));
  });

  const summary = computed(() => [
    {
      label: "Membres actifs",
      value: countLabel(members.data.value),
      pending: members.pending.value,
      failed: Boolean(members.error.value),
      to: `/orgs/${orgId.value}/members`,
      icon: Users,
    },
    {
      label: "Invitations en attente",
      value: invitations.data.value ? String(pendingCount.value) : "",
      pending: invitations.pending.value,
      failed: Boolean(invitations.error.value),
      to: `/orgs/${orgId.value}/invitations`,
      icon: Mail,
    },
    {
      label: "Services accordés",
      value: grants.data.value ? String(services.value.length) : "",
      pending: grants.pending.value,
      failed: Boolean(grants.error.value),
      to: `/orgs/${orgId.value}/access`,
      icon: Waypoints,
    },
  ]);
</script>

<template>
  <OrgFrame :org-id="orgId">
    <h1 class="sr-only">Vue d'ensemble de {{ organization?.name }}</h1>
    <div class="grid gap-6">
      <ul
        class="grid divide-y divide-line rounded-xl border border-line bg-surface sm:grid-cols-3 sm:divide-x sm:divide-y-0"
      >
        <li v-for="item in summary" :key="item.label">
          <NuxtLink :to="item.to" class="group flex items-center gap-3 px-4 py-4 hover:bg-surface-2 sm:px-5">
            <component :is="item.icon" class="size-4 shrink-0 text-ink-subtle" aria-hidden="true" />
            <span class="min-w-0 flex-1">
              <span class="block text-[0.8125rem] text-ink-muted">{{ item.label }}</span>
              <UiSkeleton v-if="item.pending && !item.value" class="mt-1 h-6 w-10" />
              <span v-else-if="item.failed" class="mt-0.5 block text-sm text-ink-subtle">Indisponible</span>
              <span v-else class="block text-xl font-semibold text-ink tabular-nums">{{ item.value }}</span>
            </span>
            <ArrowRight
              class="size-4 text-ink-subtle transition-transform group-hover:translate-x-0.5"
              aria-hidden="true"
            />
          </NuxtLink>
        </li>
      </ul>

      <div class="grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <AppSection title="Services accordés" description="Nombre de membres ayant un accès actif, par service.">
          <AppErrorState v-if="grants.error.value" :error="grants.error.value" :retry="grants.refresh" compact />
          <div v-else-if="!grants.data.value" class="grid gap-2">
            <UiSkeleton v-for="row in 2" :key="row" class="h-8 w-full" />
          </div>
          <AppEmptyState v-else-if="services.length === 0" :icon="Waypoints" title="Aucun accès à un service.">
            <UiButton as-child size="sm" variant="secondary"
              ><NuxtLink :to="`/orgs/${orgId}/access`">Donner accès</NuxtLink></UiButton
            >
          </AppEmptyState>
          <ul v-else class="-my-1 divide-y divide-line">
            <li
              v-for="item in services"
              :key="item.service"
              class="flex items-center justify-between gap-3 py-2.5 text-sm"
            >
              <span class="font-mono text-ink">{{ item.service }}</span>
              <span class="text-ink-muted tabular-nums">{{ item.count }} membre{{ item.count > 1 ? "s" : "" }}</span>
            </li>
          </ul>
        </AppSection>

        <AppSection title="Dernières actions" flush>
          <template #actions>
            <UiButton as-child size="sm" variant="ghost">
              <NuxtLink :to="`/orgs/${orgId}/audit`">Tout l'audit <ArrowRight aria-hidden="true" /></NuxtLink>
            </UiButton>
          </template>
          <div class="border-t border-line">
            <AppErrorState v-if="audit.error.value" :error="audit.error.value" :retry="audit.refresh" compact />
            <AppTableSkeleton v-else-if="!audit.data.value" :rows="3" :columns="2" />
            <AppEmptyState
              v-else-if="audit.data.value.items.length === 0"
              :icon="FileClock"
              title="Aucune action enregistrée."
            />
            <ul v-else class="divide-y divide-line">
              <li
                v-for="event in audit.data.value.items"
                :key="event.id"
                class="flex items-start gap-3 px-4 py-3 sm:px-5"
              >
                <div class="min-w-0 flex-1">
                  <p class="truncate font-mono text-[0.8125rem] text-ink">{{ event.action }}</p>
                  <p class="truncate text-[0.8125rem] text-ink-muted">{{ event.actor.label ?? "Système" }}</p>
                </div>
                <div class="flex shrink-0 flex-col items-end gap-1 text-[0.8125rem] text-ink-muted">
                  <UiBadge :tone="OUTCOME_LABELS[event.outcome].tone">{{
                    OUTCOME_LABELS[event.outcome].label
                  }}</UiBadge>
                  <AppRelativeTime :value="event.createdAt" />
                </div>
              </li>
            </ul>
          </div>
        </AppSection>
      </div>
    </div>
  </OrgFrame>
</template>
