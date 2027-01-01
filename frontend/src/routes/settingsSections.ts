import type { ComponentType } from "react";
import { Bell, BookOpen, Bot, Plug2, Terminal, UserCheck, Users } from "lucide-react";

// ── Section registry ────────────────────────────────────────────────────────
// Single source of truth for the 7 consolidated Settings consoles in the sidebar.
// Each entry drives both its link in the app sidebar (components/shell/navItems.ts)
// and the console Settings renders (routes/Settings.tsx).
// Legacy sub-sections (llmusage, skills, users, apikeys) route cleanly into internal
// tabs of their parent console, while standalone direct routes (appearance, suppressions)
// continue to render with 100% backwards compatibility.

export const SETTINGS_SECTIONS = {
  policy:     { label: "Policy & Budgets",   icon: Bot,       group: "Agent",  title: "Policy & Budgets",   subtitle: "Remediation autonomy policy, action class gates, and LLM budget usage." },
  knowledge:  { label: "Knowledge & Skills",  icon: BookOpen,  group: "Agent",  title: "Knowledge & Skills",  subtitle: "Agent ground rules, declared facts, proposals, and investigation procedures." },
  mcp:        { label: "MCP",                 icon: Terminal,  group: "Agent",  title: "MCP",                 subtitle: "Model Context Protocol client configuration and API key access." },
  connectors: { label: "Connectors",          icon: Plug2,     group: "System", title: "Connectors",          subtitle: "Cloud accounts, Kubernetes clusters, and security scanner integrations." },
  alerts:     { label: "Alerts",              icon: Bell,      group: "System", title: "Alerts",              subtitle: "Notification channels and routing rules for security events." },
  ownership:  { label: "Ownership",           icon: UserCheck, group: "System", title: "Ownership",           subtitle: "Asset owner resolution, tag mappings, and team alias groups." },
  access:     { label: "Access",              icon: Users,     group: "System", title: "Access",              subtitle: "User accounts, session management, and API credentials." },
} satisfies Record<string, {
  label: string;
  icon: ComponentType<{ className?: string }>;
  group: "Agent" | "System";
  title: string;
  subtitle: string;
  adminOnly?: boolean;
}>;

export type ConsolidatedSectionId = keyof typeof SETTINGS_SECTIONS;
export type SettingsSectionId = ConsolidatedSectionId | "appearance" | "suppressions";

export const SETTINGS_SECTION_IDS = Object.keys(SETTINGS_SECTIONS) as ConsolidatedSectionId[];

export const STANDALONE_SECTIONS = {
  appearance:   { label: "Appearance",   title: "Appearance",   subtitle: "Theme and interface display preferences." },
  suppressions: { label: "Suppressions", title: "Suppressions", subtitle: "Active, expiring, and historical finding suppressions." },
} as const;

const DEFAULT_SECTION: ConsolidatedSectionId = "connectors";

// sectionKey folds an id or label to letters and digits, so ?sub=llm-usage,
// llm_usage and LLMUsage all normalize to "llmusage".
export const sectionKey = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

export type ResolvedSettingsSection = {
  id: SettingsSectionId;
  tab?: string;
  title: string;
  subtitle: string;
};

// resolveSettingsSection reads ?sub= and optional ?tab=.
// Legacy deep links route directly to their consolidated console and tab:
// - ?sub=llmusage -> Policy & Budgets (tab: llmusage)
// - ?sub=skills -> Knowledge & Skills (tab: skills)
// - ?sub=users -> Access (tab: users)
// - ?sub=apikeys -> Access (tab: apikeys)
// - ?sub=appearance -> Appearance standalone view
// - ?sub=suppressions -> Suppressions standalone view
export function resolveSettingsSection(search: Record<string, unknown>): ResolvedSettingsSection | { unknown: string } {
  if (typeof search.sub !== "string" || search.sub === "") {
    const s = SETTINGS_SECTIONS[DEFAULT_SECTION];
    return { id: DEFAULT_SECTION, title: s.title, subtitle: s.subtitle };
  }

  const key = sectionKey(search.sub);
  const explicitTab = typeof search.tab === "string" ? sectionKey(search.tab) : undefined;

  // 1. Check legacy aliases routing into Policy & Budgets:
  if (key === "llmusage" || key === "llm") {
    return { id: "policy", tab: "llmusage", title: SETTINGS_SECTIONS.policy.title, subtitle: SETTINGS_SECTIONS.policy.subtitle };
  }
  if (key === "policy" || key === "remediation" || key === "remediationpolicy") {
    return { id: "policy", tab: explicitTab || "policy", title: SETTINGS_SECTIONS.policy.title, subtitle: SETTINGS_SECTIONS.policy.subtitle };
  }

  // 2. Check legacy aliases routing into Knowledge & Skills:
  if (key === "skills" || key === "agentskills" || key === "skill") {
    return { id: "knowledge", tab: "skills", title: SETTINGS_SECTIONS.knowledge.title, subtitle: SETTINGS_SECTIONS.knowledge.subtitle };
  }
  if (key === "knowledge" || key === "agentknowledge" || key === "context") {
    return { id: "knowledge", tab: explicitTab || "declared", title: SETTINGS_SECTIONS.knowledge.title, subtitle: SETTINGS_SECTIONS.knowledge.subtitle };
  }
  if (key === "proposals" || key === "leads") {
    return { id: "knowledge", tab: "proposals", title: SETTINGS_SECTIONS.knowledge.title, subtitle: SETTINGS_SECTIONS.knowledge.subtitle };
  }

  // 3. Check legacy aliases routing into Access:
  if (key === "users" || key === "user") {
    return { id: "access", tab: "users", title: SETTINGS_SECTIONS.access.title, subtitle: SETTINGS_SECTIONS.access.subtitle };
  }
  if (key === "apikeys" || key === "apikey" || key === "keys" || key === "key") {
    return { id: "access", tab: "apikeys", title: SETTINGS_SECTIONS.access.title, subtitle: SETTINGS_SECTIONS.access.subtitle };
  }
  if (key === "access") {
    return { id: "access", tab: explicitTab || "users", title: SETTINGS_SECTIONS.access.title, subtitle: SETTINGS_SECTIONS.access.subtitle };
  }

  // 4. Standalone direct routes:
  if (key === "appearance") {
    return { id: "appearance", title: STANDALONE_SECTIONS.appearance.title, subtitle: STANDALONE_SECTIONS.appearance.subtitle };
  }
  if (key === "suppressions" || key === "suppression") {
    return { id: "suppressions", title: STANDALONE_SECTIONS.suppressions.title, subtitle: STANDALONE_SECTIONS.suppressions.subtitle };
  }

  // 5. Match direct consolidated section IDs or labels:
  const directId = SETTINGS_SECTION_IDS.find((s) => s === key || sectionKey(SETTINGS_SECTIONS[s].label) === key);
  if (directId) {
    const s = SETTINGS_SECTIONS[directId];
    return { id: directId, tab: explicitTab, title: s.title, subtitle: s.subtitle };
  }

  return { unknown: search.sub };
}

// settingsSection is the open console's id, or undefined when ?sub= names none.
export function settingsSection(search: Record<string, unknown>): SettingsSectionId | undefined {
  const r = resolveSettingsSection(search);
  return "id" in r ? r.id : undefined;
}
