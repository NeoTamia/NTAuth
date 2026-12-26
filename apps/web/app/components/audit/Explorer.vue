<script setup lang="ts">
  // Shared audit screen (spec 5.6): filters kept in the URL, cursor table, event detail and NDJSON
  // export of the current filters. The scope (platform, organizations, services) comes from
  // GET /audit-events/scopes; `organizationId` pins the organization of an /orgs/:orgId page.
  import type { AuditEvent } from "@neotamia/ntauth-contracts";
  import { Download, FileClock, Lock } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import type { AuditListQuery, AuditScopes } from "~/lib/api/contract";
  import { formatExactDateTime, formatNumber } from "~/lib/format";
  import { OUTCOME_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  const props = defineProps<{ organizationId?: string; service?: string }>();
  const EXPORT_LIMIT = 10_000;
  const ACTION_PATTERN = /^[a-z][a-z0-9_.*-]*$/;

  const { v1, call } = useApi();
  const scopes = useAsyncData<AuditScopes>(
    `audit.scopes:${props.organizationId ?? "all"}`,
    () => call(() => v1["audit-events"].scopes.get()),
    { server: false }
  );

  type Filters = {
    actorUserId: string;
    action: string;
    outcome: string;
    service: string;
    organizationId: string;
    from: string;
    to: string;
  };

  /** Local calendar day boundaries, sent as ISO 8601 instants. */
  function dayStart(value: string): string | undefined {
    return value ? new Date(`${value}T00:00:00`).toISOString() : undefined;
  }
  function dayEnd(value: string): string | undefined {
    return value ? new Date(`${value}T23:59:59.999`).toISOString() : undefined;
  }

  function toQuery(filters: Filters): Omit<AuditListQuery, "cursor" | "limit"> {
    return compactQuery({
      actorUserId: filters.actorUserId.trim(),
      action: ACTION_PATTERN.test(filters.action.trim()) ? filters.action.trim() : "",
      outcome: filters.outcome as AuditListQuery["outcome"] | "",
      service: props.service ?? filters.service,
      organizationId: props.organizationId ?? filters.organizationId,
      from: dayStart(filters.from),
      to: dayEnd(filters.to),
    }) as Omit<AuditListQuery, "cursor" | "limit">;
  }

  const list = useCursorList<AuditEvent, Filters>({
    key: `audit:${props.organizationId ?? "all"}`,
    filters: { actorUserId: "", action: "", outcome: "", service: "", organizationId: "", from: "", to: "" },
    fetchPage: (filters, cursor) =>
      call(() => v1["audit-events"].get({ query: { ...toQuery(filters), ...(cursor ? { cursor } : {}) } })),
  });

  const actionInvalid = computed(
    () => Boolean(list.filters.action.trim()) && !ACTION_PATTERN.test(list.filters.action.trim())
  );
  const periodInvalid = computed(() =>
    Boolean(list.filters.from && list.filters.to && list.filters.from > list.filters.to)
  );
  const emptyScope = computed(() => {
    const value = scopes.data.value;
    const forbidden =
      asApiError(list.error.value ?? scopes.error.value).status === 403 &&
      Boolean(list.error.value ?? scopes.error.value);
    return (
      forbidden || (value ? !value.platform && value.organizations.length === 0 && value.services.length === 0 : false)
    );
  });

  const organizationNames = computed(
    () => new Map((scopes.data.value?.organizations ?? []).map(org => [org.id, org.name]))
  );
  const organizationOptions = computed(() =>
    (scopes.data.value?.organizations ?? []).map(org => ({ value: org.id, label: org.name }))
  );
  const serviceOptions = computed(() => (scopes.data.value?.services ?? []).map(key => ({ value: key, label: key })));
  const outcomeOptions = Object.entries(OUTCOME_LABELS).map(([value, entry]) => ({ value, label: entry.label }));

  function actorLabel(event: AuditEvent): string {
    if (event.actor.type === "system") return "Système";
    if (event.actor.type === "client") return `Application ${event.actor.clientId ?? ""}`.trim();
    return event.actor.label ?? event.actor.userId ?? "Utilisateur inconnu";
  }

  // --- Detail ---------------------------------------------------------------------------------
  const selected = ref<AuditEvent | null>(null);
  const detailOpen = computed({
    get: () => selected.value !== null,
    set: value => {
      if (!value) selected.value = null;
    },
  });
  function filterActor(userId: string | null) {
    if (!userId) return;
    list.filters.actorUserId = userId;
    selected.value = null;
  }

  // --- Export ---------------------------------------------------------------------------------
  const exporting = ref(false);
  const exportError = ref("");
  const exportResult = ref<{ lines: number; truncated: boolean } | null>(null);

  async function toNdjson(data: unknown): Promise<string> {
    if (typeof data === "string") return data;
    if (data && typeof data === "object" && Symbol.asyncIterator in data) {
      const chunks: string[] = [];
      for await (const chunk of data as AsyncIterable<unknown>)
        chunks.push(typeof chunk === "string" ? chunk : JSON.stringify(chunk));
      return chunks.join("\n");
    }
    if (Array.isArray(data)) return data.map(entry => JSON.stringify(entry)).join("\n");
    return data ? JSON.stringify(data) : "";
  }

  async function exportNdjson() {
    if (exporting.value) return;
    exporting.value = true;
    exportError.value = "";
    exportResult.value = null;
    try {
      let response: Response | undefined;
      const data = await call(async () => {
        const result = await v1["audit-events"].export.get({ query: toQuery(list.filters) });
        response = result.response;
        return result;
      });
      const text = await toNdjson(data);
      const lines = text.split("\n").filter(line => line.trim()).length;
      const truncated = response?.headers.get("x-ntauth-export-truncated") === "true" || lines >= EXPORT_LIMIT;
      const blob = new Blob([text.endsWith("\n") || !text ? text : `${text}\n`], { type: "application/x-ndjson" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `audit-${new Date().toISOString().slice(0, 19).replaceAll(":", "-")}.ndjson`;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      exportResult.value = { lines, truncated };
    } catch (failure) {
      const apiError = asApiError(failure);
      exportError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      exporting.value = false;
    }
  }
</script>

<template>
  <div>
    <AppEmptyState
      v-if="emptyScope"
      :icon="Lock"
      title="Vous n'avez accès à aucun journal d'audit"
      description="L'audit est réservé aux administrateurs d'organisation, aux propriétaires de service et aux administrateurs de la plateforme."
      class="rounded-xl border border-line bg-surface"
    />
    <template v-else>
      <form
        class="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        role="search"
        aria-label="Filtres de l'audit"
        @submit.prevent
      >
        <UiField
          id="audit-action"
          label="Action"
          :error="actionInvalid ? 'Préfixe en minuscules, par exemple oauth. ou iam.policy.' : undefined"
        >
          <template #default="{ describedby, invalid }">
            <UiInput
              id="audit-action"
              v-model="list.filters.action"
              class="font-mono"
              placeholder="oauth."
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <UiField id="audit-outcome" label="Résultat">
          <UiSelect id="audit-outcome" v-model="list.filters.outcome" :options="outcomeOptions" placeholder="Tous" />
        </UiField>
        <UiField id="audit-actor" label="Acteur (identifiant)">
          <template #default="{ describedby }">
            <UiInput
              id="audit-actor"
              v-model="list.filters.actorUserId"
              class="font-mono"
              autocomplete="off"
              :spellcheck="false"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <UiField v-if="!service && serviceOptions.length > 0" id="audit-service" label="Service">
          <UiSelect id="audit-service" v-model="list.filters.service" :options="serviceOptions" placeholder="Tous" />
        </UiField>
        <UiField v-if="!organizationId && organizationOptions.length > 0" id="audit-organization" label="Organisation">
          <UiSelect
            id="audit-organization"
            v-model="list.filters.organizationId"
            :options="organizationOptions"
            placeholder="Toutes"
          />
        </UiField>
        <UiField id="audit-from" label="Du">
          <UiInput id="audit-from" v-model="list.filters.from" type="date" />
        </UiField>
        <UiField
          id="audit-to"
          label="Au"
          :error="periodInvalid ? 'La fin de la période précède son début.' : undefined"
        >
          <template #default="{ describedby, invalid }">
            <UiInput
              id="audit-to"
              v-model="list.filters.to"
              type="date"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
      </form>

      <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p class="text-[0.8125rem] text-ink-muted">
          L'export reprend les filtres affichés et s'arrête à {{ formatNumber(EXPORT_LIMIT) }} lignes.
        </p>
        <div class="flex gap-2">
          <UiButton v-if="list.filtered.value" variant="ghost" size="sm" @click="list.resetFilters()"
            >Effacer les filtres</UiButton
          >
          <UiButton variant="secondary" size="sm" :loading="exporting" @click="exportNdjson">
            <Download aria-hidden="true" />Exporter (NDJSON)
          </UiButton>
        </div>
      </div>
      <UiAlert v-if="exportError" tone="danger" live="alert" class="mb-4">{{ exportError }}</UiAlert>
      <UiAlert
        v-else-if="exportResult?.truncated"
        tone="warning"
        live="status"
        class="mb-4"
        title="Export tronqué"
        data-testid="export-truncated"
      >
        Le fichier contient les {{ formatNumber(exportResult.lines) }} premières lignes. Réduisez la période ou ajoutez
        des filtres pour tout exporter.
      </UiAlert>
      <UiAlert v-else-if="exportResult" tone="success" live="status" class="mb-4" data-testid="export-done">
        Export téléchargé : {{ formatNumber(exportResult.lines) }} ligne{{ exportResult.lines > 1 ? "s" : "" }}.
      </UiAlert>

      <div class="overflow-hidden rounded-xl border border-line bg-surface">
        <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
        <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" :columns="5" />
        <AppEmptyState
          v-else-if="list.items.value.length === 0"
          :icon="FileClock"
          title="Aucun événement sur cette période."
          :description="list.filtered.value ? 'Élargissez la période ou retirez des filtres.' : undefined"
        />
        <div v-else class="overflow-x-auto">
          <table class="data-table" data-testid="audit-table">
            <thead>
              <tr>
                <th scope="col">Date</th>
                <th scope="col">Action</th>
                <th scope="col">Résultat</th>
                <th scope="col" class="max-sm:hidden">Acteur</th>
                <th v-if="!organizationId" scope="col" class="max-lg:hidden">Organisation</th>
                <th scope="col" class="max-md:hidden">Service</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="event in list.items.value" :key="event.id">
                <td class="text-ink-muted"><AppRelativeTime :value="event.createdAt" /></td>
                <td>
                  <button
                    type="button"
                    class="rounded-sm text-left font-mono text-[0.8125rem] text-ink underline decoration-line-strong underline-offset-3 hover:decoration-ink"
                    :aria-label="`Voir le détail de ${event.action}`"
                    @click="selected = event"
                  >
                    {{ event.action }}
                  </button>
                </td>
                <td>
                  <UiBadge :tone="OUTCOME_LABELS[event.outcome].tone">{{
                    OUTCOME_LABELS[event.outcome].label
                  }}</UiBadge>
                </td>
                <td class="max-w-[14rem] truncate max-sm:hidden">{{ actorLabel(event) }}</td>
                <td v-if="!organizationId" class="text-ink-muted max-lg:hidden">
                  {{
                    event.organizationId
                      ? (organizationNames.get(event.organizationId) ?? "Autre organisation")
                      : "Plateforme"
                  }}
                </td>
                <td class="font-mono text-[0.8125rem] text-ink-muted max-md:hidden">{{ event.service ?? "" }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <AppLoadMore
        :has-more="Boolean(list.nextCursor.value)"
        :loading="list.loadingMore.value"
        :error="list.moreError.value"
        :count="list.items.value.length"
        @more="list.loadMore()"
      />
    </template>

    <UiDialog
      v-model:open="detailOpen"
      :title="selected?.action ?? 'Événement'"
      :description="selected ? formatExactDateTime(selected.createdAt) : undefined"
      size="lg"
    >
      <div v-if="selected" class="grid gap-5" data-testid="audit-detail">
        <dl class="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
          <div>
            <dt class="text-ink-muted">Résultat</dt>
            <dd class="mt-0.5">
              <UiBadge :tone="OUTCOME_LABELS[selected.outcome].tone">{{
                OUTCOME_LABELS[selected.outcome].label
              }}</UiBadge>
            </dd>
          </div>
          <div>
            <dt class="text-ink-muted">Acteur</dt>
            <dd class="mt-0.5 break-all text-ink">
              {{ actorLabel(selected) }}
              <UiButton
                v-if="selected.actor.userId && !list.filters.actorUserId"
                variant="link"
                size="sm"
                class="ml-1 text-[0.8125rem]"
                @click="filterActor(selected.actor.userId)"
              >
                Filtrer sur cet acteur
              </UiButton>
            </dd>
          </div>
          <div>
            <dt class="text-ink-muted">Ressource</dt>
            <dd class="mt-0.5 font-mono text-[0.8125rem] break-all text-ink">
              {{ selected.resourceType }}{{ selected.resourceId ? ` · ${selected.resourceId}` : "" }}
            </dd>
          </div>
          <div>
            <dt class="text-ink-muted">Organisation et service</dt>
            <dd class="mt-0.5 text-ink">
              {{
                selected.organizationId
                  ? (organizationNames.get(selected.organizationId) ?? selected.organizationId)
                  : "Plateforme"
              }}
              <span v-if="selected.service" class="font-mono text-[0.8125rem]"> · {{ selected.service }}</span>
            </dd>
          </div>
          <div v-if="selected.actor.clientId">
            <dt class="text-ink-muted">Application</dt>
            <dd class="mt-0.5 font-mono text-[0.8125rem] text-ink">{{ selected.actor.clientId }}</dd>
          </div>
          <div class="sm:col-span-2">
            <dt class="text-ink-muted">Référence de la requête</dt>
            <dd class="mt-0.5 flex items-center gap-1">
              <code class="min-w-0 truncate font-mono text-[0.8125rem] text-ink" data-testid="audit-request-id">{{
                selected.requestId
              }}</code>
              <UiCopyButton :value="selected.requestId" label="Copier la référence" />
            </dd>
          </div>
        </dl>
        <div>
          <h3 class="text-sm font-medium text-ink">Métadonnées</h3>
          <p v-if="Object.keys(selected.metadata).length === 0" class="mt-1 text-sm text-ink-muted">
            Aucune métadonnée.
          </p>
          <dl v-else class="mt-2 divide-y divide-line rounded-lg border border-line">
            <div v-for="(value, key) in selected.metadata" :key="key" class="flex gap-4 px-3 py-2 text-[0.8125rem]">
              <dt class="w-40 shrink-0 font-mono text-ink-muted">{{ key }}</dt>
              <dd class="min-w-0 font-mono break-all text-ink">{{ value === null ? "null" : String(value) }}</dd>
            </div>
          </dl>
        </div>
      </div>
    </UiDialog>
  </div>
</template>
