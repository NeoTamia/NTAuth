<script setup lang="ts">
  // Organization creation (platform admin): name, then a slug generated from it and still editable.
  import type { Organization } from "@neotamia/ntauth-contracts";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import { SLUG_PATTERN, slugify } from "~/lib/slug";

  const emit = defineEmits<{ created: [organization: Organization] }>();
  const open = defineModel<boolean>("open", { default: false });
  const { v1, call } = useApi();
  const name = ref("");
  const slug = ref("");
  const slugTouched = ref(false);
  const busy = ref(false);
  const fields = useFormErrors({ name: "org-name", slug: "org-slug" });

  watch(open, value => {
    if (value) {
      name.value = "";
      slug.value = "";
      slugTouched.value = false;
      fields.clear();
    }
  });
  watch(name, value => {
    if (!slugTouched.value) slug.value = slugify(value);
  });

  async function submit() {
    if (busy.value) return;
    fields.clear();
    if (!name.value.trim()) fields.set("name", "Indiquez le nom de l'organisation.");
    if (!SLUG_PATTERN.test(slug.value)) fields.set("slug", "Lettres minuscules, chiffres et tirets uniquement.");
    if (Object.keys(fields.errors.value).length > 0) return;
    busy.value = true;
    try {
      const organization = await call(() => v1.organizations.post({ name: name.value.trim(), slug: slug.value }));
      open.value = false;
      emit("created", organization);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "ORGANIZATION_SLUG_TAKEN") fields.set("slug", problemMessage(apiError.code));
      else if (apiError.code === "VALIDATION_ERROR") await fields.apply(apiError);
      else fields.general.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <UiDialog
    v-model:open="open"
    title="Créer une organisation"
    description="Les membres sont ensuite ajoutés par invitation."
  >
    <form id="create-org-form" class="grid gap-4" novalidate @submit.prevent="submit">
      <UiField id="org-name" label="Nom" :error="fields.errors.value.name">
        <template #default="{ describedby, invalid }">
          <UiInput
            id="org-name"
            v-model="name"
            maxlength="160"
            autocomplete="off"
            :invalid="invalid"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiField
        id="org-slug"
        label="Identifiant"
        hint="Utilisé dans les adresses et les jetons. Lettres minuscules, chiffres et tirets."
        :error="fields.errors.value.slug"
      >
        <template #default="{ describedby, invalid }">
          <UiInput
            id="org-slug"
            v-model="slug"
            maxlength="80"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            class="font-mono"
            :invalid="invalid"
            :describedby="describedby"
            @input="slugTouched = true"
          />
        </template>
      </UiField>
      <UiAlert v-if="fields.general.value && !Object.keys(fields.errors.value).length" tone="danger" live="alert">
        {{ fields.general.value }}
      </UiAlert>
    </form>
    <template #footer>
      <UiButton variant="secondary" :disabled="busy" @click="open = false">Annuler</UiButton>
      <UiButton type="submit" form="create-org-form" :loading="busy">Créer l'organisation</UiButton>
    </template>
  </UiDialog>
</template>
