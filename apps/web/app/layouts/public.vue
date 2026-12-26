<template>
  <div class="flex min-h-dvh flex-col">
    <header class="mx-auto flex w-full max-w-[28rem] items-center px-5 pt-6 sm:pt-12">
      <AppBrandMark />
    </header>
    <main id="main" class="mx-auto flex w-full max-w-[28rem] flex-1 flex-col px-5 pt-8 pb-10 sm:pt-10">
      <div class="sm:rounded-2xl sm:border sm:border-line sm:bg-surface sm:p-8 sm:shadow-raised">
        <slot />
      </div>
    </main>
    <footer
      class="mx-auto flex w-full max-w-[28rem] items-center justify-between gap-4 px-5 pb-6 text-xs text-ink-subtle"
    >
      <span>Service d'identité de NeoTamia</span>
      <AppThemeSwitch />
    </footer>
  </div>
</template>
