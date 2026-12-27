// Pages behind a session: `definePageMeta({ middleware: "auth" })`. The server still decides every
// authorization; this only avoids rendering an account page for a signed-out visitor.
export default defineNuxtRouteMiddleware(async to => {
  const session = await useAuthSession().getSession();
  if (!session) return navigateTo(`/sign-in?redirect=${encodeURIComponent(to.fullPath)}`);
});
