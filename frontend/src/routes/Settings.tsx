import { Link, lazyRouteComponent, useNavigate, useRouterState } from "@tanstack/react-router";
import { Suspense, useEffect, useState, type ComponentType } from "react";
import { Loading, PageHeader } from "../components/ui";
import { useIsAdmin, useMe } from "../lib/queries";
import { resolveSettingsSection, SETTINGS_SECTION_IDS, SETTINGS_SECTIONS, type SettingsSectionId } from "./settingsSections";

// Each section is its own chunk, loaded when it opens. lazyRouteComponent (not
// React.lazy) reloads the page once when a chunk is gone after a deploy, as the
// routes do, instead of failing the section.
const PolicySection = lazyRouteComponent(() => import("./RemediationPolicy"), "PolicySection");
const LLMUsageSection = lazyRouteComponent(() => import("./LLMUsage"), "LLMUsageSection");
const KnowledgeSection = lazyRouteComponent(() => import("./Knowledge"), "KnowledgeSection");
const MCPSection = lazyRouteComponent(() => import("./Mcp"), "MCPSection");
const ConnectorsSection = lazyRouteComponent(() => import("./Connectors"), "ConnectorsSection");
const AlertsSection = lazyRouteComponent(() => import("./AlertChannels"), "AlertsSection");
const OwnershipSection = lazyRouteComponent(() => import("./OwnershipSettings"), "OwnershipSection");
const UsersSection = lazyRouteComponent(() => import("./Users"), "UsersSection");
const APIKeysSection = lazyRouteComponent(() => import("./ApiKeys"), "APIKeysSection");
const AppearanceSection = lazyRouteComponent(() => import("./Appearance"), "AppearanceSection");
const SuppressionsSection = lazyRouteComponent(() => import("./Suppressions"), "SuppressionsSection");

// Consolidated Policy & Budgets console: internal tabs for Remediation Policy and LLM Usage.
function PolicyConsole({ initialTab = "policy", onTabChange }: ConsoleProps) {
  const [activeTab, setActiveTab] = useState<"policy" | "llmusage">(() =>
    initialTab === "llmusage" ? "llmusage" : "policy"
  );

  useEffect(() => {
    setActiveTab(initialTab === "llmusage" ? "llmusage" : "policy");
  }, [initialTab]);

  return (
    <div className="space-y-4">
      <div role="tablist" aria-label="Policy & Budgets tabs" className="-mx-1 mb-2 flex gap-1 border-b border-border-subtle">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "policy"}
          onClick={() => { setActiveTab("policy"); onTabChange?.("policy"); }}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "policy"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Remediation Policy
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "llmusage"}
          onClick={() => { setActiveTab("llmusage"); onTabChange?.("llmusage"); }}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "llmusage"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          LLM Usage
        </button>
      </div>
      {activeTab === "policy" ? <PolicySection /> : <LLMUsageSection />}
    </div>
  );
}

// Consolidated Access console: internal tabs for Users and API Keys.
function AccessConsole({ initialTab, onTabChange }: ConsoleProps) {
  const me = useMe();
  const [chosenTab, setChosenTab] = useState<string | undefined>(initialTab);
  useEffect(() => { setChosenTab(initialTab); }, [initialTab]);
  if (me.isLoading) return <Loading />;
  const activeTab = chosenTab === "apikeys" || (!chosenTab && me.data?.role !== "admin") ? "apikeys" : "users";
  const selectTab = (tab: "users" | "apikeys") => {
    setChosenTab(tab);
    onTabChange?.(tab);
  };

  return (
    <div className="space-y-4">
      <div role="tablist" aria-label="Access tabs" className="-mx-1 mb-2 flex gap-1 border-b border-border-subtle">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "users"}
          onClick={() => selectTab("users")}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "users"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Users
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "apikeys"}
          onClick={() => selectTab("apikeys")}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "apikeys"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          API Keys
        </button>
      </div>
      {activeTab === "users" ? <UsersSection /> : <APIKeysSection />}
    </div>
  );
}

type ConsoleProps = { initialTab?: string; onTabChange?: (tab: string) => void };

const SECTION_COMPONENTS: Record<SettingsSectionId, ComponentType<ConsoleProps>> = {
  policy: PolicyConsole,
  knowledge: KnowledgeSection,
  access: AccessConsole,
  mcp: MCPSection,
  connectors: ConnectorsSection,
  alerts: AlertsSection,
  ownership: OwnershipSection,
  appearance: AppearanceSection,
  suppressions: SuppressionsSection,
};

// Settings renders one focused console. The 7 consolidated consoles live in the
// app sidebar (routes/settingsSections.ts). Each view receives its own specific
// heading and 1-line subtitle. Legacy URLs (?sub=llmusage, ?sub=skills, ?sub=users,
// ?sub=apikeys) open directly on their matching console tab. Standalone views
// (?sub=appearance, ?sub=suppressions) remain fully accessible directly.
export function Settings() {
  const { location } = useRouterState();
  const navigate = useNavigate();
  const search = location.search as Record<string, unknown>;
  const section = resolveSettingsSection(search);

  if (!("id" in section)) {
    return (
      <div className="mx-auto max-w-3xl">
        <PageHeader title="Settings" subtitle="Settings section not found." />
        <UnknownSection requested={section.unknown} />
      </div>
    );
  }

  const Active = SECTION_COMPONENTS[section.id];

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader title={section.title} subtitle={section.subtitle} />
      {Active ? (
        <Suspense fallback={<Loading rows={6} />} key={section.id}>
          <Active
            initialTab={section.id === "access" && typeof search.sub === "string" && search.sub.trim().toLowerCase() === "access" && !search.tab ? undefined : section.tab}
            onTabChange={(tab) => void navigate({ to: "/settings", search: { ...search, sub: section.id, tab } as Record<string, string>, replace: true })}
          />
        </Suspense>
      ) : (
        <UnknownSection requested={section.id} />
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
