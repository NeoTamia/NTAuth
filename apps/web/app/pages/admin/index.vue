<script setup lang="ts">
  // Platform administration home (spec 5.5): shortcuts and alerts. Every call needs an elevated
  // platform admin; the global client handles 428 (enrollment) and the step-up dialog.
  import { BookKey, Building2, Layers, ListChecks, ShieldCheck, Users } from "@lucide/vue";
  import { formatDate } from "~/lib/format";
  import { EMAIL_JOB_STATE, emailTemplateLabel } from "~/lib/labels";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Administration" });

  const { v1, call } = useApi();
  const ROTATION_DAYS = 90;
  const DAY = 24 * 3600_000;

  const alerts = useAsyncData(
    "admin.alerts",
    async () => {
      // Sequential on purpose: the first call may open the step-up dialog, the second then reuses
      // the elevation instead of competing for the same dialog.
      const admins = await call(() =>
        v1.users.get({ query: { platformRole: "platform_admin", status: "active", limit: 2 } })
      );
      const keys = await call(() => v1.oauth["signing-keys"].get());
      // Failed for good or waiting for another attempt; never the content of the message.
      const emails = await call(() => v1["email-jobs"].get({ query: { limit: 5 } }));
      return { admins: admins.items, keys: keys.items, emails: emails.items, moreEmails: emails.nextCursor !== null };
    },
    { server: false }
  );

  const activeKey = computed(() => alerts.data.value?.keys.find(key => key.active));
  const nextRotation = computed(() =>
    activeKey.value ? new Date(new Date(activeKey.value.createdAt).getTime() + ROTATION_DAYS * DAY) : undefined
  );
  const keyAgeDays = computed(() =>
    activeKey.value ? Math.floor((Date.now() - new Date(activeKey.value.createdAt).getTime()) / DAY) : 0
  );
  const singleAdmin = computed(() => (alerts.data.value?.admins.length ?? 2) < 2);
  const rotationSoon = computed(
    () =>
      Boolean(activeKey.value) &&
      (keyAgeDays.value >= 80 || (nextRotation.value?.getTime() ?? Infinity) - Date.now() <= 10 * DAY)
  );
  const noKey = computed(() => Boolean(alerts.data.value) && !activeKey.value);
  const failedEmails = computed(() => alerts.data.value?.emails ?? []);
  const hasAlert = computed(
    () => singleAdmin.value || rotationSoon.value || noKey.value || failedEmails.value.length > 0
  );

  const shortcuts = [
    { to: "/admin/users", label: "Utilisateurs", detail: "Statuts, sessions, rôles plateforme, MFA", icon: Users },
    { to: "/admin/organizations", label: "Organisations", detail: "Création et suspension", icon: Building2 },
    { to: "/admin/services", label: "Services", detail: "Propriétaires, statuts et catalogues", icon: Layers },
    { to: "/admin/oauth-clients", label: "Clients OAuth", detail: "Redirect URIs, scopes, secrets", icon: BookKey },
    { to: "/admin/signing-keys", label: "Clés de signature", detail: "Clés publiées et rotation", icon: ShieldCheck },
    { to: "/admin/audit", label: "Audit global", detail: "Tous les événements de la plateforme", icon: ListChecks },
  ];
</script>

<template>
  <div class="max-w-5xl">
    <AppPageHeader
      title="Administration"
      description="Les actions de cette section demandent le mode administrateur, actif 10 minutes après la saisie de votre code."
    />

    <AppSection title="Alertes" class="mb-6">
      <AppErrorState v-if="alerts.error.value" :error="alerts.error.value" :retry="alerts.refresh" compact />
      <div v-else-if="!alerts.data.value" class="grid gap-2">
        <UiSkeleton class="h-14 w-full" />
        <UiSkeleton class="h-14 w-full" />
      </div>
      <div v-else class="grid gap-3" data-testid="admin-alerts">
        <UiAlert v-if="singleAdmin" tone="warning" title="Un seul administrateur de la plateforme">
          Si ce compte est perdu, plus personne ne pourra administrer NTAuth. Désignez un second administrateur.
          <template #actions>
            <UiButton as-child size="sm" variant="secondary"
              ><NuxtLink to="/admin/users">Voir les utilisateurs</NuxtLink></UiButton
            >
          </template>
        </UiAlert>
        <UiAlert v-if="rotationSoon && nextRotation" tone="warning" title="Rotation de la clé de signature proche">
          La clé active a {{ keyAgeDays }} jours. La prochaine rotation est prévue le {{ formatDate(nextRotation) }}.
          <template #actions>
            <UiButton as-child size="sm" variant="secondary"
              ><NuxtLink to="/admin/signing-keys">Voir les clés</NuxtLink></UiButton
            >
          </template>
        </UiAlert>
        <UiAlert v-if="noKey" tone="info" title="Aucune clé de signature active">
          Une clé sera générée à la première émission de jeton.
        </UiAlert>
        <UiAlert v-if="failedEmails.length > 0" tone="warning" title="Envois d'email en échec">
          Vérifiez la configuration SMTP et les journaux du worker. Le contenu des messages n'est jamais affiché.
          <ul class="mt-2 grid gap-1.5" data-testid="email-failures">
            <li v-for="job in failedEmails" :key="job.id" class="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span class="font-medium">{{ emailTemplateLabel(job.template) }}</span>
              <span v-if="job.recipient">à {{ job.recipient }}</span>
              <UiBadge :tone="EMAIL_JOB_STATE[job.state].tone">{{ EMAIL_JOB_STATE[job.state].label }}</UiBadge>
              <span>{{ job.attempts }} / {{ job.maxAttempts }} essais</span>
              <code v-if="job.lastErrorCode" class="font-mono text-[0.75rem]">{{ job.lastErrorCode }}</code>
              <AppRelativeTime :value="job.failedAt ?? job.createdAt" />
            </li>
          </ul>
          <p v-if="alerts.data.value.moreEmails" class="mt-2">D'autres envois sont en échec.</p>
        </UiAlert>
        <p v-if="!hasAlert" class="text-sm text-ink-muted">Aucune alerte.</p>
      </div>
    </AppSection>

    <h2 class="mb-3 text-[0.9375rem] font-semibold text-ink">Raccourcis</h2>
    <ul class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      <li v-for="item in shortcuts" :key="item.to">
        <NuxtLink
          :to="item.to"
          class="flex h-full items-start gap-3 rounded-xl border border-line bg-surface px-4 py-3.5 transition-colors hover:bg-surface-2"
        >
          <component :is="item.icon" class="mt-0.5 size-4 shrink-0 text-accent-ink" aria-hidden="true" />
          <span class="min-w-0">
            <span class="block text-sm font-medium text-ink">{{ item.label }}</span>
            <span class="block text-[0.8125rem] leading-5 text-ink-muted">{{ item.detail }}</span>
          </span>
        </NuxtLink>
      </li>
    </ul>
  </div>
</template>
