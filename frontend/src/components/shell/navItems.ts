import type { ComponentType } from "react";
// Every sidebar icon is a monochrome lucide glyph drawn in currentColor, so
// each entry reads the same weight and colour; only the active entry's icon
// turns teal, from CSS (.vg-nav-item[aria-current="page"] svg). The
// two-tone brand icons in ../icons carry fixed colours and stay off the nav.
import {
  Activity, Crosshair, Database, DollarSign, GitCompare, Globe, Layers, Network, ShieldAlert, ShieldCheck, Users,
} from "lucide-react";
import { SETTINGS_SECTIONS, SETTINGS_SECTION_IDS, settingsSection } from "../../routes/settingsSections";

// The app sidebar's contents. Every page the router serves is one entry here;
// Settings sections come from the Settings registry, so a new section shows up
// in the sidebar without a second list to update.

export type NavItem = {
  id: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  to: string;
  // Settings sections are one route told apart by ?sub=.
  sub?: string;
  adminOnly?: boolean;
  // Single-key shortcut (no modifiers), as on the old top tabs.
  shortcut?: string;
};

export type NavGroup = { label: string; items: NavItem[] };

const settingsItems = (group: "Agent" | "System"): NavItem[] =>
  SETTINGS_SECTION_IDS.filter((id) => SETTINGS_SECTIONS[id].group === group).map((id) => {
    const s = SETTINGS_SECTIONS[id];
    return {
      id: `settings-${id}`,
      label: s.label,
      icon: s.icon,
      to: "/settings",
      sub: id,
      adminOnly: "adminOnly" in s && typeof s.adminOnly === "boolean" ? s.adminOnly : undefined,
    };
  });

export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Overview",
    items: [{ id: "home", label: "Home", icon: Crosshair, to: "/home", shortcut: "h" }],
  },
  {
    label: "Triage",
    items: [
      { id: "findings", label: "Findings", icon: ShieldAlert, to: "/investigate/findings" },
      { id: "decisions", label: "Decisions", icon: Activity, to: "/decisions", shortcut: "d" },
      { id: "posture", label: "Posture", icon: ShieldCheck, to: "/compliance", shortcut: "c" },
      { id: "drift", label: "Drift", icon: GitCompare, to: "/investigate/drift" },
    ],
  },
  {
    label: "Inventory",
    items: [
      { id: "graph", label: "Graph", icon: Network, to: "/investigate/graph", shortcut: "i" },
      { id: "assets", label: "Assets", icon: Layers, to: "/investigate/assets" },
      { id: "identity", label: "Identity", icon: Users, to: "/investigate/identity" },
      { id: "data", label: "Data", icon: Database, to: "/investigate/dspm" },
      { id: "domains", label: "Domains", icon: Globe, to: "/investigate/domains" },
      { id: "cost", label: "Cost", icon: DollarSign, to: "/investigate/cost" },
    ],
  },
  { label: "Agent", items: settingsItems("Agent") },
  { label: "System", items: settingsItems("System") },
];

export function isActive(item: NavItem, pathname: string, search: Record<string, unknown>): boolean {
  if (item.sub) return pathname === item.to && settingsSection(search) === item.sub;
  return pathname === item.to || pathname.startsWith(`${item.to}/`);
}

// activeEntry finds the sidebar entry for the current page, for the top bar's
// breadcrumb and to keep the active entry's group open.
export function activeEntry(
  pathname: string,
  search: Record<string, unknown>,
): { group: NavGroup; item: NavItem } | null {
  for (const group of NAV_GROUPS) {
    const item = group.items.find((i) => isActive(i, pathname, search));
    if (item) return { group, item };
  }
  return null;
}
