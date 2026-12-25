import { Link, lazyRouteComponent, useRouterState } from "@tanstack/react-router";
import { Suspense, type ComponentType } from "react";
import { Loading, PageHeader } from "../components/ui";
import { useIsAdmin } from "../lib/queries";
import { resolveSettingsSection, SETTINGS_SECTION_IDS, SETTINGS_SECTIONS, type SettingsSectionId } from "./settingsSections";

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
  const section = resolveSettingsSection(location.search as Record<string, unknown>);
  const Active = "id" in section ? SECTION_COMPONENTS[section.id] : undefined;

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader title="Settings" subtitle="Connectors, alerting, remediation policy, and access controls." />
      {Active ? (
        <Suspense fallback={<Loading rows={6} />}>
          <Active />
        </Suspense>
      ) : (
        <UnknownSection requested={"unknown" in section ? section.unknown : ""} />
      )}
    </div>
  );
}

// UnknownSection names a ?sub= that matches no section and lists the real
// ones, instead of opening Connectors as if that had been asked for.
function UnknownSection({ requested }: { requested: string }) {
  const isAdmin = useIsAdmin();
  const ids = SETTINGS_SECTION_IDS.filter((id) => isAdmin || !("adminOnly" in SETTINGS_SECTIONS[id]));
  return (
    <div role="alert" className="rounded-lg border border-amber/30 bg-amber/5 p-4 text-[13px] text-text-2">
      <p className="font-medium text-text">There is no settings section “{requested}”.</p>
      <p className="mt-1 text-[12px] text-text-3">Pick one:</p>
      <ul className="mt-2 flex flex-wrap gap-2">
        {ids.map((id) => (
          <li key={id}>
            <Link to="/settings" search={{ sub: id } as Record<string, string>} className="text-[12px] text-teal hover:underline">
              {SETTINGS_SECTIONS[id].label}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
