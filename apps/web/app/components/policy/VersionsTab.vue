<script setup lang="ts">
  // Version history (spec 5.4): author, date, source of a rollback, diff between two versions and
  // rollback, which creates a new version from an old one.
  import type { Policy, PolicyVersion } from "@neotamia/ntauth-contracts";
  import { History } from "@lucide/vue";
  import { ApiError, asApiError } from "~/lib/api-error";
  import { formatDocument } from "~/lib/policy-editor";

  const props = defineProps<{ policy: Policy; organizationName: string; readOnly: boolean }>();
  const emit = defineEmits<{ changed: [policy: Policy] }>();
  const { v1, call } = useApi();
  const toast = useToast();

  const versions = useAsyncData(
    () => `policy-versions:${props.policy.id}:${props.policy.currentVersion}`,
    () => call(() => v1.policies({ policyId: props.policy.id }).versions.get({ query: { limit: 100 } })),
    { watch: [() => props.policy.currentVersion] }
  );
  const list = computed<PolicyVersion[]>(() =>
    [...(versions.data.value?.items ?? [])].toSorted((a, b) => b.version - a.version)
  );

  const from = ref("");
  const to = ref("");
  watch(
    list,
    value => {
      if (!value.length) return;
      to.value = String(value[0]?.version ?? "");
      from.value = String(value[1]?.version ?? value[0]?.version ?? "");
    },
    { immediate: true }
  );
  const options = computed(() =>
    list.value.map(version => ({ value: String(version.version), label: `Version ${version.version}` }))
  );
  const versionOf = (value: string) => list.value.find(version => String(version.version) === value);

  const target = ref<PolicyVersion>();
  const rollbackOpen = ref(false);
  function askRollback(version: PolicyVersion) {
    target.value = version;
    rollbackOpen.value = true;
  }
  async function rollback() {
    if (!target.value) return;
    try {
      const updated = await call(() =>
        v1.policies({ policyId: props.policy.id }).rollback.post({
          targetVersion: target.value?.version as number,
          expectedVersion: props.policy.currentVersion,
        })
      );
      toast.show(`Version ${target.value.version} restaurée comme version ${updated.currentVersion}.`);
      emit("changed", updated);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "POLICY_VERSION_CONFLICT") {
        const latest = await call(() => v1.policies({ policyId: props.policy.id }).get()).catch(() => null);
        if (latest) emit("changed", latest);
        throw new ApiError({ status: 409, code: "POLICY_VERSION_CONFLICT" });
      }
      throw failure;
    }
  }
</script>

<template>
  <div class="grid gap-6">
    <AppSection title="Historique" flush>
      <AppTableSkeleton v-if="versions.pending.value && !versions.data.value" :rows="3" :columns="3" />
      <AppErrorState v-else-if="versions.error.value" :error="versions.error.value" :retry="versions.refresh" compact />
      <AppEmptyState v-else-if="list.length === 0" :icon="History" title="Aucune version" />
      <ul v-else class="divide-y divide-line border-t border-line" data-testid="policy-versions">
        <li v-for="version in list" :key="version.version" class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-5">
          <span class="font-mono text-sm font-semibold text-ink tabular-nums">v{{ version.version }}</span>
          <div class="min-w-0 flex-1">
            <p class="flex flex-wrap items-center gap-2 text-sm text-ink">
              {{ version.createdBy.name || version.createdBy.userId }}
              <UiBadge v-if="version.version === policy.currentVersion" tone="accent">Version courante</UiBadge>
              <UiBadge v-if="version.sourceVersion !== null">Restauration de la v{{ version.sourceVersion }}</UiBadge>
            </p>
            <p class="text-[0.8125rem] text-ink-muted"><AppRelativeTime :value="version.createdAt" /></p>
          </div>
          <UiButton
            v-if="!readOnly && version.version !== policy.currentVersion"
            size="sm"
            variant="secondary"
            @click="askRollback(version)"
          >
            Restaurer
          </UiButton>
        </li>
      </ul>
    </AppSection>

    <AppSection v-if="list.length > 1" title="Comparer deux versions">
      <div class="mb-4 grid gap-3 sm:grid-cols-2">
        <UiField id="diff-from" label="Version de départ">
          <UiSelect id="diff-from" v-model="from" :options="options" />
        </UiField>
        <UiField id="diff-to" label="Version d'arrivée">
          <UiSelect id="diff-to" v-model="to" :options="options" />
        </UiField>
      </div>
      <PolicyDiffView
        v-if="versionOf(from) && versionOf(to)"
        :before="formatDocument(versionOf(from)?.document)"
        :after="formatDocument(versionOf(to)?.document)"
        :before-label="`Version ${from}`"
        :after-label="`Version ${to}`"
      />
    </AppSection>

    <UiConfirmDialog
      v-model:open="rollbackOpen"
      :title="`Restaurer la version ${target?.version} de « ${policy.name} »`"
      :description="`Une nouvelle version ${policy.currentVersion + 1} reprendra le document de la version ${target?.version}. Elle s'appliquera aussitôt aux membres concernés de ${organizationName}.`"
      confirm-label="Restaurer cette version"
      tone="primary"
      :action="rollback"
    />
  </div>
</template>
