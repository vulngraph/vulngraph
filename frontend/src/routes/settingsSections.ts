import type { ComponentType } from "react";
import { Bell, BookOpen, Bot, Coins, EyeOff, Key, Palette, Plug2, ScrollText, Terminal, UserCheck, Users } from "lucide-react";

// ── Section registry ────────────────────────────────────────────────────────
// Single source of truth for the Settings sections: each entry drives both its
// link in the app sidebar (components/shell/navItems.ts) and the pane Settings
// renders (routes/Settings.tsx maps every id to its component), so a
// typo/rename can't desync the two. `group` is the sidebar group the link sits
// in. It holds no component, so the sidebar reading it on every page does not
// pull the Settings page into the entry chunk.

export const SETTINGS_SECTIONS = {
  policy:       { label: "Remediation Policy", icon: Bot,      group: "Agent" },
  knowledge:    { label: "Agent knowledge",   icon: BookOpen, group: "Agent" },
  skills:       { label: "Agent skills",      icon: ScrollText, group: "Agent" },
  mcp:          { label: "MCP",               icon: Terminal, group: "Agent" },
  llmusage:     { label: "LLM Usage",         icon: Coins,    group: "Agent",  adminOnly: true },
  connectors:   { label: "Connectors",        icon: Plug2,    group: "System" },
  alerts:       { label: "Alerts",            icon: Bell,     group: "System" },
  apikeys:      { label: "API Keys",          icon: Key,      group: "System" },
  suppressions: { label: "Suppressions",      icon: EyeOff,   group: "System" },
  ownership:    { label: "Ownership",         icon: UserCheck, group: "System" },
  users:        { label: "Users",             icon: Users,    group: "System", adminOnly: true },
  appearance:   { label: "Appearance",        icon: Palette,  group: "System" },
} satisfies Record<string, {
  label: string;
  icon: ComponentType<{ className?: string }>;
  group: "Agent" | "System";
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
