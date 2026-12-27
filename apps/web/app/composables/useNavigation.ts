// Navigation built from GET /api/v1/me (spec 5.1): it only hides entries, the server decides.
import {
  AppWindow,
  BookKey,
  Building2,
  FileClock,
  Fingerprint,
  House,
  KeyRound,
  LayoutGrid,
  Layers,
  ListChecks,
  Mail,
  ScrollText,
  ShieldCheck,
  User,
  Users,
  UsersRound,
  Waypoints,
} from "@lucide/vue";
import type { Component } from "vue";

export interface NavItem {
  to: string;
  label: string;
  icon: Component;
  exact?: boolean;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export function organizationNav(orgId: string): NavItem[] {
  const base = `/orgs/${orgId}`;
  return [
    { to: base, label: "Vue d'ensemble", icon: LayoutGrid, exact: true },
    { to: `${base}/members`, label: "Membres", icon: Users },
    { to: `${base}/invitations`, label: "Invitations", icon: Mail },
    { to: `${base}/groups`, label: "Groupes", icon: UsersRound },
    { to: `${base}/access`, label: "Accès aux services", icon: Waypoints },
    { to: `${base}/policies`, label: "Policies", icon: ScrollText },
    { to: `${base}/audit`, label: "Audit", icon: FileClock },
  ];
}

export function useNavigation() {
  const { me, isPlatformAdmin, administeredOrganizations } = useMe();
  const route = useRoute();

  const currentOrgId = computed(() => {
    const match = /^\/orgs\/([^/]+)/.exec(route.path);
    return match?.[1];
  });

  const groups = computed<NavGroup[]>(() => {
    const result: NavGroup[] = [
      {
        label: "Mon compte",
        items: [
          { to: "/account", label: "Profil", icon: User, exact: true },
          { to: "/account/security", label: "Sécurité", icon: KeyRound, exact: true },
          { to: "/account/security/mfa", label: "Double authentification", icon: Fingerprint },
          { to: "/account/applications", label: "Applications connectées", icon: AppWindow },
        ],
      },
    ];
    if (isPlatformAdmin.value || administeredOrganizations.value.length > 0) {
      result.push({
        label: "Organisations",
        items: [{ to: "/orgs", label: "Mes organisations", icon: Building2, exact: true }],
      });
    }
    const owned = me.value?.serviceOwnerOf ?? [];
    if (owned.length > 0 && !isPlatformAdmin.value) {
      result.push({
        label: "Mes services",
        items: owned.map(key => ({ to: `/services/${key}`, label: key, icon: Layers })),
      });
    }
    if (isPlatformAdmin.value) {
      result.push({
        label: "Administration",
        items: [
          { to: "/admin", label: "Accueil", icon: House, exact: true },
          { to: "/admin/users", label: "Utilisateurs", icon: Users },
          { to: "/admin/organizations", label: "Organisations", icon: Building2 },
          { to: "/admin/services", label: "Services", icon: Layers },
          { to: "/admin/oauth-clients", label: "Clients OAuth", icon: BookKey },
          { to: "/admin/signing-keys", label: "Clés de signature", icon: ShieldCheck },
          { to: "/admin/audit", label: "Audit global", icon: ListChecks },
        ],
      });
    }
    return result;
  });

  function isActive(item: NavItem): boolean {
    return item.exact ? route.path === item.to : route.path === item.to || route.path.startsWith(`${item.to}/`);
  }

  return { groups, currentOrgId, isActive };
}
