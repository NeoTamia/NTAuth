<script setup lang="ts">
  // Action menu (row actions, account menu). Items are plain objects so callers stay declarative.
  import {
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuPortal,
    DropdownMenuRoot,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
  } from "reka-ui";
  import type { MenuItem } from "~/lib/ui";
  import { cn } from "~/lib/utils";

  defineProps<{ items: readonly MenuItem[]; align?: "start" | "end" }>();
</script>

<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger as-child><slot /></DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent
        :align="align ?? 'end'"
        :side-offset="6"
        class="z-50 min-w-48 origin-(--reka-dropdown-menu-content-transform-origin) rounded-lg border border-line bg-surface p-1 shadow-raised [animation:ntauth-enter_150ms_var(--ease-out)]"
      >
        <template v-for="item in items" :key="item.label">
          <DropdownMenuSeparator v-if="item.separatorBefore" class="my-1 h-px bg-line" />
          <DropdownMenuItem
            :disabled="item.disabled"
            :class="
              cn(
                'flex h-9 cursor-default items-center rounded-md px-2.5 text-sm outline-none select-none data-disabled:opacity-50 data-highlighted:bg-surface-2',
                item.tone === 'danger' ? 'text-danger-ink data-highlighted:bg-danger-soft' : 'text-ink'
              )
            "
            @select="item.onSelect()"
          >
            {{ item.label }}
          </DropdownMenuItem>
        </template>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
