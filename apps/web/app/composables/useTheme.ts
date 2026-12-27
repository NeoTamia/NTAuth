// Light, dark or system appearance. The cookie lets the server render the right `data-theme`, so
// a pinned theme never flashes; "system" leaves the CSS light-dark() pairs to the OS preference.
export type ThemeChoice = "system" | "light" | "dark";

export function useTheme() {
  const cookie = useCookie<ThemeChoice>("ntauth-theme", {
    default: () => "system",
    sameSite: "lax",
    maxAge: 60 * 60 * 24 * 365,
  });
  const choice = computed<ThemeChoice>({
    get: () => (cookie.value === "light" || cookie.value === "dark" ? cookie.value : "system"),
    set: value => {
      cookie.value = value;
    },
  });
  return { choice };
}
