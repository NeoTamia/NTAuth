<script setup lang="ts">
  // Member page (spec 5.4): role and status, service grants, groups, policies attached directly and
  // effective policies per service (read only). Blocks load and fail independently.
  import type { Group, Member, Policy, ServiceGrant } from "@neotamia/ntauth-contracts";
  import { ScrollText, ShieldOff, UsersRound, Waypoints } from "@lucide/vue";
  import { ApiError } from "~/lib/api-error";
  import { GRANT_STATUS, MEMBERSHIP_STATUS, ROLE_LABELS } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const userId = computed(() => String(route.params.userId));
  const { v1, call } = useApi();
  const { organization, readOnly, isOwner } = useOrganization(orgId);
  const orgApi = () => v1.organizations({ orgId: orgId.value });

  // There is no GET for a single membership: the member comes from the list (active and suspended
  // first, then removed).
  const member = useAsyncData<Member | null>(
    () => `org-member:${orgId.value}:${userId.value}`,
    async () => {
      const current = await call(() => orgApi().members.get({ query: { limit: 100 } }));
      const found = current.items.find(item => item.userId === userId.value);
      if (found) return found;
      const removed = await call(() => orgApi().members.get({ query: { status: "removed", limit: 100 } }));
      return removed.items.find(item => item.userId === userId.value) ?? null;
    }
  );
  useHead({ title: computed(() => member.data.value?.name ?? "Membre") });

  const grants = useAsyncData(
    () => `org-member-grants:${orgId.value}:${userId.value}`,
    () => call(() => orgApi()["service-grants"].get({ query: { userId: userId.value, limit: 100 } })),
    { server: false }
  );

  const groups = useAsyncData<Group[]>(
    () => `org-member-groups:${orgId.value}:${userId.value}`,
    async () => {
      const page = await call(() => orgApi().groups.get({ query: { limit: 100 } }));
      const memberships = await Promise.all(
        page.items.map(async group => {
          const members = await call(() => v1.groups({ groupId: group.id }).members.get({ query: { limit: 100 } }));
          return members.items.some(item => item.userId === userId.value) ? group : null;
        })
      );
      return memberships.filter((group): group is Group => group !== null);
    },
    { server: false }
  );

  const directPolicies = useAsyncData<Policy[]>(
    () => `org-member-policies:${orgId.value}:${userId.value}`,
    async () => {
      const page = await call(() => orgApi().policies.get({ query: { limit: 100 } }));
      const attached = await Promise.all(
        page.items
          .filter(policy => policy.attachmentCount > 0)
          .map(async policy => {
            const attachments = await call(() =>
              v1.policies({ policyId: policy.id }).attachments.get({ query: { limit: 100 } })
            );
            return attachments.items.some(
              item => item.principal.type === "user" && item.principal.userId === userId.value
            )
              ? policy
              : null;
          })
      );
      return attached.filter((policy): policy is Policy => policy !== null);
    },
    { server: false }
  );

  // Effective policies: one service at a time, among the services of the member's grants.
  const grantedServices = computed(() => [
    ...new Set(
      (grants.data.value?.items ?? []).filter(grant => grant.status !== "revoked").map(grant => grant.service)
    ),
  ]);
  // Computed rather than watched: the server must render the same selected service as the client.
  const chosenService = ref("");
  const service = computed({
    get: () =>
      grantedServices.value.includes(chosenService.value) ? chosenService.value : (grantedServices.value[0] ?? ""),
    set: value => {
      chosenService.value = value;
    },
  });
  const effective = useAsyncData(
    () => `org-member-effective:${orgId.value}:${userId.value}:${service.value}`,
    () => {
      if (!service.value) return Promise.resolve(null);
      const effectiveApi = orgApi().members({ userId: userId.value })["effective-policies"];
      return call(() => effectiveApi.get({ query: { service: service.value } }));
    },
    { server: false, watch: [service] }
  );
  const activeGrant = computed(() =>
    grants.data.value?.items.find(grant => grant.service === service.value && grant.status === "active")
  );

  const notFound = new ApiError({ status: 404, code: "NOT_FOUND" });
  const granting = ref(false);
  const orgName = computed(() => organization.value?.name ?? "");

  function memberChanged(value: Member | null) {
    if (value) member.data.value = value;
    else member.refresh();
    grants.refresh();
    groups.refresh();
    directPolicies.refresh();
  }

  function grantChanged(index: number, grant: ServiceGrant) {
    // useAsyncData data is a shallow ref: replace the page object so the table updates.
    const page = grants.data.value;
    if (page)
      grants.data.value = { ...page, items: page.items.map((item, position) => (position === index ? grant : item)) };
    effective.refresh();
  }

  function grantCreated(grant: ServiceGrant) {
    const page = grants.data.value;
    if (page) grants.data.value = { ...page, items: [grant, ...page.items] };
    if (!service.value) service.value = grant.service;
  }
</script>

<template>
  <OrgFrame :org-id="orgId">
    <AppErrorState v-if="member.error.value" :error="member.error.value" :retry="member.refresh" />
    <div v-else-if="member.pending.value && !member.data.value" class="grid gap-3">
      <UiSkeleton class="h-8 w-64" />
      <UiSkeleton class="h-28 w-full rounded-xl" />
    </div>
    <AppErrorState v-else-if="!member.data.value" :error="notFound" />
    <template v-else>
      <AppPageHeader
        :title="member.data.value.name || member.data.value.email"
        :description="member.data.value.email"
        :back="{ to: `/orgs/${orgId}/members`, label: 'Membres' }"
      >
        <template #badges>
          <UiBadge :tone="MEMBERSHIP_STATUS[member.data.value.status].tone">
            {{ MEMBERSHIP_STATUS[member.data.value.status].label }}
          </UiBadge>
        </template>
        <template #actions>
          <OrgMemberActions
            :org-id="orgId"
            :org-name="orgName"
            :member="member.data.value"
            :can-manage-owners="isOwner"
            :disabled="readOnly"
            variant="buttons"
            @changed="memberChanged"
          />
        </template>
      </AppPageHeader>

      <div class="grid gap-6">
        <AppSection>
          <dl class="grid gap-4 text-sm sm:grid-cols-3">
            <div>
              <dt class="text-ink-muted">Rôle</dt>
              <dd class="mt-0.5 font-medium text-ink">{{ ROLE_LABELS[member.data.value.role] }}</dd>
            </div>
            <div>
              <dt class="text-ink-muted">Membre depuis</dt>
              <dd class="mt-0.5 text-ink"><AppRelativeTime :value="member.data.value.joinedAt" mode="absolute" /></dd>
            </div>
            <div>
              <dt class="text-ink-muted">Compte NTAuth</dt>
              <dd class="mt-0.5 text-ink">{{ member.data.value.userStatus === "active" ? "Actif" : "Inactif" }}</dd>
            </div>
          </dl>
        </AppSection>

        <AppSection
          title="Accès aux services"
          description="Le droit d'entrer dans un service, pour cette organisation."
          flush
        >
          <template #actions>
            <UiButton
              v-if="!readOnly && member.data.value.status === 'active'"
              size="sm"
              variant="secondary"
              @click="granting = true"
            >
              Donner accès
            </UiButton>
          </template>
          <div class="border-t border-line">
            <AppErrorState v-if="grants.error.value" :error="grants.error.value" :retry="grants.refresh" compact />
            <AppTableSkeleton v-else-if="!grants.data.value" :rows="2" :columns="3" />
            <AppEmptyState
              v-else-if="grants.data.value.items.length === 0"
              :icon="Waypoints"
              title="Aucun accès à un service"
              description="Sans accès, ce membre ne peut obtenir aucun jeton et n'a aucune policy effective."
            >
              <UiButton v-if="!readOnly && member.data.value.status === 'active'" size="sm" @click="granting = true">
                Donner accès
              </UiButton>
            </AppEmptyState>
            <div v-else class="overflow-x-auto">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Service</th>
                    <th scope="col">Statut</th>
                    <th scope="col" class="max-sm:hidden">Depuis</th>
                    <th scope="col"><span class="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(grant, index) in grants.data.value.items" :key="grant.id">
                    <td class="font-mono">{{ grant.service }}</td>
                    <td>
                      <UiBadge :tone="GRANT_STATUS[grant.status].tone">{{ GRANT_STATUS[grant.status].label }}</UiBadge>
                    </td>
                    <td class="text-ink-muted max-sm:hidden"><AppRelativeTime :value="grant.createdAt" /></td>
                    <td class="w-12">
                      <OrgGrantActions
                        :grant="grant"
                        :org-name="orgName"
                        :disabled="readOnly"
                        @changed="value => grantChanged(index, value)"
                      />
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </AppSection>

        <div class="grid gap-6 lg:grid-cols-2">
          <AppSection title="Groupes">
            <AppErrorState v-if="groups.error.value" :error="groups.error.value" :retry="groups.refresh" compact />
            <div v-else-if="!groups.data.value" class="grid gap-2">
              <UiSkeleton v-for="row in 2" :key="row" class="h-8" />
            </div>
            <AppEmptyState
              v-else-if="groups.data.value.length === 0"
              :icon="UsersRound"
              title="Membre d'aucun groupe."
            />
            <ul v-else class="-my-1 divide-y divide-line">
              <li v-for="group in groups.data.value" :key="group.id" class="py-2.5 text-sm">
                <NuxtLink :to="`/orgs/${orgId}/groups/${group.id}`" class="font-medium text-ink hover:underline">
                  {{ group.name }}
                </NuxtLink>
              </li>
            </ul>
          </AppSection>

          <AppSection title="Policies attachées directement">
            <AppErrorState
              v-if="directPolicies.error.value"
              :error="directPolicies.error.value"
              :retry="directPolicies.refresh"
              compact
            />
            <div v-else-if="!directPolicies.data.value" class="grid gap-2">
              <UiSkeleton v-for="row in 2" :key="row" class="h-8" />
            </div>
            <AppEmptyState
              v-else-if="directPolicies.data.value.length === 0"
              :icon="ScrollText"
              title="Aucune policy attachée directement."
              description="Ses droits peuvent venir de son rôle ou de ses groupes."
            />
            <ul v-else class="-my-1 divide-y divide-line">
              <li
                v-for="policy in directPolicies.data.value"
                :key="policy.id"
                class="flex items-center justify-between gap-3 py-2.5 text-sm"
              >
                <NuxtLink :to="`/orgs/${orgId}/policies/${policy.id}`" class="font-medium text-ink hover:underline">
                  {{ policy.name }}
                </NuxtLink>
                <span class="font-mono text-xs text-ink-muted"
                  >{{ policy.service }} · v{{ policy.currentVersion }}</span
                >
              </li>
            </ul>
          </AppSection>
        </div>

        <AppSection
          title="Policies effectives"
          description="Ce que le service reçoit pour ce membre : union des policies de son rôle, de ses groupes et des attachements directs."
        >
          <template v-if="grantedServices.length > 1" #actions>
            <label for="effective-service" class="sr-only">Service</label>
            <UiSelect
              id="effective-service"
              v-model="service"
              :options="grantedServices.map(key => ({ value: key, label: key }))"
              class="w-44"
            />
          </template>
          <AppEmptyState
            v-if="grants.data.value && grantedServices.length === 0"
            :icon="ShieldOff"
            title="Aucune policy effective"
            description="Sans accès à un service, tout est refusé par défaut."
          />
          <AppErrorState
            v-else-if="effective.error.value"
            :error="effective.error.value"
            :retry="effective.refresh"
            compact
          />
          <div v-else-if="!effective.data.value" class="grid gap-2">
            <UiSkeleton v-for="row in 2" :key="row" class="h-10" />
          </div>
          <template v-else>
            <UiAlert v-if="!activeGrant" tone="warning" class="mb-4">
              L'accès à {{ service }} n'est pas actif : aucune policy n'est effective pour ce service.
            </UiAlert>
            <AppEmptyState
              v-if="effective.data.value.policies.length === 0"
              :icon="ShieldOff"
              title="Aucune policy effective"
              :description="`Refus par défaut : sans policy qui l'autorise, toute action sur ${service} est refusée.`"
            />
            <ul v-else class="grid gap-3" data-testid="effective-policies">
              <li
                v-for="policy in effective.data.value.policies"
                :key="policy.id"
                class="rounded-lg border border-line"
              >
                <div class="flex items-center justify-between gap-3 border-b border-line px-3.5 py-2.5">
                  <NuxtLink
                    :to="`/orgs/${orgId}/policies/${policy.id}`"
                    class="text-sm font-medium text-ink hover:underline"
                  >
                    {{ policy.name }}
                  </NuxtLink>
                  <span class="font-mono text-xs text-ink-muted">version {{ policy.version }}</span>
                </div>
                <ul class="divide-y divide-line text-[0.8125rem]">
                  <li
                    v-for="(statement, index) in policy.statements"
                    :key="index"
                    class="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3.5 py-2"
                  >
                    <UiBadge :tone="statement.effect === 'Allow' ? 'success' : 'danger'">
                      {{ statement.effect === "Allow" ? "Autoriser" : "Refuser" }}
                    </UiBadge>
                    <span class="font-mono break-all text-ink">{{ statement.actions.join(", ") }}</span>
                    <span class="text-ink-muted">sur</span>
                    <span class="font-mono break-all text-ink">{{ statement.resources.join(", ") }}</span>
                  </li>
                </ul>
              </li>
            </ul>
            <p class="mt-3 text-xs text-ink-subtle">
              L'origine de chaque policy (rôle, groupe ou attachement direct) n'est pas encore fournie par l'API.
            </p>
          </template>
        </AppSection>
      </div>

      <OrgGrantDialog
        v-model:open="granting"
        :org-id="orgId"
        :org-name="orgName"
        :user-id="userId"
        :exclude-services="grantedServices"
        @created="grantCreated"
      />
    </template>
  </OrgFrame>
</template>
