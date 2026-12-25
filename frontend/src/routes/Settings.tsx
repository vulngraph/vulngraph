import { lazyRouteComponent, useRouterState } from "@tanstack/react-router";
import { Suspense, type ComponentType } from "react";
import { Loading, PageHeader } from "../components/ui";
import { settingsSection, type SettingsSectionId } from "./settingsSections";

// Each section is its own chunk, loaded when it opens. lazyRouteComponent (not
// React.lazy) reloads the page once when a chunk is gone after a deploy, as the
// routes do, instead of failing the section.
const SECTION_COMPONENTS: Record<SettingsSectionId, ComponentType> = {
  policy: lazyRouteComponent(() => import("./RemediationPolicy"), "PolicySection"),
  knowledge: lazyRouteComponent(() => import("./Knowledge"), "KnowledgeSection"),
  skills: lazyRouteComponent(() => import("./Skills"), "SkillsSection"),
  mcp: lazyRouteComponent(() => import("./Mcp"), "MCPSection"),
  llmusage: lazyRouteComponent(() => import("./LLMUsage"), "LLMUsageSection"),
  connectors: lazyRouteComponent(() => import("./Connectors"), "ConnectorsSection"),
  alerts: lazyRouteComponent(() => import("./AlertChannels"), "AlertsSection"),
  apikeys: lazyRouteComponent(() => import("./ApiKeys"), "APIKeysSection"),
  suppressions: lazyRouteComponent(() => import("./Suppressions"), "SuppressionsSection"),
  ownership: lazyRouteComponent(() => import("./OwnershipSettings"), "OwnershipSection"),
  users: lazyRouteComponent(() => import("./Users"), "UsersSection"),
  appearance: lazyRouteComponent(() => import("./Appearance"), "AppearanceSection"),
};

// Settings renders one section. The section links live in the app sidebar
// (routes/settingsSections.ts); admin-only sections are hidden there for
// everyone else, and each section still guards a direct ?sub= link itself.
export function Settings() {
  const { location } = useRouterState();
  const Active = SECTION_COMPONENTS[settingsSection(location.search as Record<string, unknown>)];

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader title="Settings" subtitle="Connectors, alerting, remediation policy, and access controls." />
      <Suspense fallback={<Loading rows={6} />}>
        <Active />
      </Suspense>
    </div>
  );
}
