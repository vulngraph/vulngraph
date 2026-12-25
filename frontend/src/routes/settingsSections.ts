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

// sectionKey folds an id or label to letters and digits, so ?sub=llm-usage,
// llm_usage and LLMUsage all name the "LLM Usage" section (llmusage).
const sectionKey = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

// resolveSettingsSection reads ?sub=. No sub opens the default section; a sub
// that names no section is returned as unknown, so the page can say so rather
// than silently showing Connectors for a typo or an old bookmark.
export function resolveSettingsSection(search: Record<string, unknown>): { id: SettingsSectionId } | { unknown: string } {
  if (typeof search.sub !== "string" || search.sub === "") return { id: DEFAULT_SECTION };
  const key = sectionKey(search.sub);
  const id = SETTINGS_SECTION_IDS.find((s) => s === key || sectionKey(SETTINGS_SECTIONS[s].label) === key);
  return id ? { id } : { unknown: search.sub };
}

// settingsSection is the open section's id, or undefined when ?sub= names none.
export function settingsSection(search: Record<string, unknown>): SettingsSectionId | undefined {
  const r = resolveSettingsSection(search);
  return "id" in r ? r.id : undefined;
}
