import { useRouterState } from "@tanstack/react-router";
import { lazy, Suspense, type ComponentType } from "react";
import { Bell, BookOpen, Bot, Coins, EyeOff, Key, Palette, Plug2, ScrollText, Terminal, Users } from "lucide-react";
import { Loading, PageHeader } from "../components/ui";

// Each section is its own chunk: the sidebar reads this registry on every
// page, and only the open section's code should load.
const ConnectorsSection = lazy(() => import("./Connectors").then((m) => ({ default: m.ConnectorsSection })));
const AlertsSection = lazy(() => import("./AlertChannels").then((m) => ({ default: m.AlertsSection })));
const PolicySection = lazy(() => import("./RemediationPolicy").then((m) => ({ default: m.PolicySection })));
const APIKeysSection = lazy(() => import("./ApiKeys").then((m) => ({ default: m.APIKeysSection })));
const SuppressionsSection = lazy(() => import("./Suppressions").then((m) => ({ default: m.SuppressionsSection })));
const UsersSection = lazy(() => import("./Users").then((m) => ({ default: m.UsersSection })));
const MCPSection = lazy(() => import("./Mcp").then((m) => ({ default: m.MCPSection })));
const LLMUsageSection = lazy(() => import("./LLMUsage").then((m) => ({ default: m.LLMUsageSection })));
const KnowledgeSection = lazy(() => import("./Knowledge").then((m) => ({ default: m.KnowledgeSection })));
const SkillsSection = lazy(() => import("./Skills").then((m) => ({ default: m.SkillsSection })));
const AppearanceSection = lazy(() => import("./Appearance").then((m) => ({ default: m.AppearanceSection })));

// ── Section registry ────────────────────────────────────────────────────────
// Single source of truth: each entry drives both its link in the app sidebar
// (components/shell/navItems.ts) and the rendered pane, so a typo/rename can't
// desync the two. `group` is the sidebar group the link sits in.

export const SETTINGS_SECTIONS = {
  policy:       { label: "Remediation Policy", icon: Bot,      group: "Agent",  Component: PolicySection },
  knowledge:    { label: "Agent knowledge",   icon: BookOpen, group: "Agent",  Component: KnowledgeSection },
  skills:       { label: "Agent skills",      icon: ScrollText, group: "Agent", Component: SkillsSection },
  mcp:          { label: "MCP",               icon: Terminal, group: "Agent",  Component: MCPSection },
  llmusage:     { label: "LLM Usage",         icon: Coins,    group: "Agent",  Component: LLMUsageSection, adminOnly: true },
  connectors:   { label: "Connectors",        icon: Plug2,    group: "System", Component: ConnectorsSection },
  alerts:       { label: "Alerts",            icon: Bell,     group: "System", Component: AlertsSection },
  apikeys:      { label: "API Keys",          icon: Key,      group: "System", Component: APIKeysSection },
  suppressions: { label: "Suppressions",      icon: EyeOff,   group: "System", Component: SuppressionsSection },
  users:        { label: "Users",             icon: Users,    group: "System", Component: UsersSection, adminOnly: true },
  appearance:   { label: "Appearance",        icon: Palette,  group: "System", Component: AppearanceSection },
} satisfies Record<string, {
  label: string;
  icon: ComponentType<{ className?: string }>;
  group: "Agent" | "System";
  Component: ComponentType;
  adminOnly?: boolean;
}>;

export type SettingsSectionId = keyof typeof SETTINGS_SECTIONS;

export const SETTINGS_SECTION_IDS = Object.keys(SETTINGS_SECTIONS) as SettingsSectionId[];

const DEFAULT_SECTION: SettingsSectionId = "connectors";

// settingsSection reads ?sub=. Unknown values (old bookmarks, typos) fall back
// to the first section instead of rendering an empty page.
export function settingsSection(search: Record<string, unknown>): SettingsSectionId {
  const requested = typeof search.sub === "string" ? search.sub : DEFAULT_SECTION;
  return (SETTINGS_SECTION_IDS as string[]).includes(requested)
    ? (requested as SettingsSectionId)
    : DEFAULT_SECTION;
}

// ── Page ──────────────────────────────────────────────────────────────────────

// Settings renders one section. The section links live in the app sidebar;
// admin-only sections are hidden there for everyone else, and each section
// still guards a direct ?sub= link itself.
export function Settings() {
  const { location } = useRouterState();
  const sub = settingsSection(location.search as Record<string, unknown>);
  const Active = SETTINGS_SECTIONS[sub].Component;

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader title="Settings" subtitle="Connectors, alerting, remediation policy, and access controls." />
      <Suspense fallback={<Loading rows={6} />}>
        <Active />
      </Suspense>
    </div>
  );
}
