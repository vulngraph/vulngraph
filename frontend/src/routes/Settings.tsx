import { useRouterState } from "@tanstack/react-router";
import type { ComponentType } from "react";
import { Bell, BookOpen, Bot, Coins, EyeOff, Key, Palette, Plug2, ScrollText, Terminal, Users } from "lucide-react";
import { PageHeader } from "../components/ui";
import { ConnectorsSection } from "./Connectors";
import { AlertsSection } from "./AlertChannels";
import { PolicySection } from "./RemediationPolicy";
import { APIKeysSection } from "./ApiKeys";
import { SuppressionsSection } from "./Suppressions";
import { UsersSection } from "./Users";
import { MCPSection } from "./Mcp";
import { LLMUsageSection } from "./LLMUsage";
import { KnowledgeSection } from "./Knowledge";
import { SkillsSection } from "./Skills";
import { AppearanceSection } from "./Appearance";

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
      <Active />
    </div>
  );
}
