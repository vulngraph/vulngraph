import { Link } from "@tanstack/react-router";
import { useState } from "react";
import {
  useClaims, useConnectors, useFindingSummary, useIsAdmin, useKnowledgeGaps,
  useKubernetesCoverage, useMe, useOwnerKeySuggestions, useOwnerSettings, useSaveOwnerSettings,
} from "../lib/queries";

const linkClass = "text-[11px] text-teal hover:underline";
const cloudTypes = new Set(["aws", "aws_org", "gcp", "azure", "oci"]);

function Meter({ value, total }: { value: number; total: number }) {
  if (total === 0) return <p className="mt-1 text-[11px] text-text-3">No items to measure</p>;
  const percent = Math.round((value / total) * 100);
  return <div className="mt-1 flex items-center gap-2"><div className="h-1.5 flex-1 rounded bg-surface-3"><div className="h-full rounded bg-teal" style={{ width: `${percent}%` }} /></div><span className="text-[11px] text-text-3">{percent}%</span></div>;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="min-w-0 space-y-1 rounded-lg border border-border-subtle bg-surface p-3"><h3 className="text-xs font-medium text-text">{title}</h3>{children}</section>;
}

export function EstateContextControlRoom({ onDeclare }: { onDeclare?: () => void }) {
  const admin = useIsAdmin();
  const me = useMe();
  const connectors = useConnectors();
  const owners = useOwnerSettings();
  const suggestions = useOwnerKeySuggestions(admin);
  const save = useSaveOwnerSettings();
  const [enabling, setEnabling] = useState(false);
  const [enableError, setEnableError] = useState("");
  const summary = useFindingSummary();
  const clusters = useKubernetesCoverage();
  const claims = useClaims();
  const gaps = useKnowledgeGaps(admin);

  const cloud = connectors.data?.filter((c) => c.enabled && cloudTypes.has(c.type));
  // Account overrides alone do not declare the whole connector's environment.
  const declared = cloud?.filter((c) => Boolean(c.environment)) ?? [];
  const missing = cloud?.filter((c) => !c.environment) ?? [];
  const ownerCounts = summary.data?.by_owner;
  const unowned = ownerCounts?.unowned ?? 0;
  const pending = ownerCounts?.not_enriched ?? 0;
  const owned = ownerCounts ? Object.entries(ownerCounts).filter(([k]) => k !== "unowned" && k !== "not_enriched").reduce((n, [, v]) => n + v, 0) : 0;
  const keys = owners.data ? new Set([...owners.data.env_tag_keys, ...owners.data.tag_keys]) : undefined;
  const activeClaims = claims.data?.pages.flatMap((p) => p.items).filter((n) => n.status === "confirmed").length;

  async function enableKey(key: string) {
    setEnabling(true);
    setEnableError("");
    try {
      const fresh = await owners.refetch({ throwOnError: true });
      if (!fresh.data) throw new Error("Owner configuration could not be read");
      if (fresh.data.tag_keys.includes(key) || fresh.data.env_tag_keys.includes(key)) return;
      await save.mutateAsync({ tag_keys: [...fresh.data.tag_keys, key], aliases: fresh.data.aliases });
    } catch (error) {
      setEnableError(error instanceof Error ? error.message : "Unknown error");
    } finally {
      setEnabling(false);
    }
  }

  return (
    <div className="rounded-xl border border-border-subtle bg-surface-2 p-3">
      <h2 className="mb-3 font-display text-sm text-text">Estate Context</h2>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <Section title="Connector environments">
          <p className="text-xs text-text-2">{connectors.isError ? "unread" : !cloud ? "—" : `${declared.length} / ${cloud.length} whole connectors declared`}</p>
          {!connectors.isError && cloud && <Meter value={declared.length} total={cloud.length} />}
          {missing.length > 0 && !connectors.isError && <p className="break-words text-[11px] text-text-3">Not declared: {missing.slice(0, 3).map((c) => c.name).join(", ")}{missing.length > 3 ? "…" : ""}. Per-account declarations may exist.</p>}
          <Link to="/settings" search={{ sub: "connectors" }} className={linkClass}>Declare environments →</Link>
        </Section>
        <Section title="Asset ownership">
          <p className="text-xs text-text-2">{owners.isError ? "unread" : !keys ? "—" : `${keys.size} active tag keys`}</p>
          <p className="text-[11px] text-text-3">{summary.isError || (summary.data && !ownerCounts) ? "Ownership counts unread" : !ownerCounts ? "—" : `${owned} owned · ${unowned} unowned · ${pending} not yet resolved`}</p>
          {!summary.isError && ownerCounts && <><Meter value={owned} total={owned + unowned} /><p className="text-[11px] text-text-3">of resolved open findings</p></>}
          {summary.data?.owner_config_known === false && <p className="text-[11px] text-amber">Owner aliases unread; counts may not be folded.</p>}
          {admin && owners.data && !owners.isError && !suggestions.isError && suggestions.data?.items.filter((s) => !keys?.has(s.key)).map((s) => <button key={s.key} type="button" disabled={enabling || save.isPending} onClick={() => void enableKey(s.key)} className="mr-1 rounded border border-teal/30 px-1.5 py-0.5 text-[11px] text-teal disabled:opacity-50">+ Enable {s.key}</button>)}
          {enableError && <p role="alert" className="text-[11px] text-red">Could not save: {enableError}</p>}
          {suggestions.isError && <p className="text-[11px] text-text-3">Suggestions unread</p>}
        </Section>
        <Section title="Kubernetes coverage">
          <p className="text-xs text-text-2">{clusters.isError ? "unread" : !clusters.data ? "—" : `${clusters.data.total - clusters.data.uncovered} / ${clusters.data.total} covered${clusters.data.truncated ? " (read set)" : ""}`}</p>
          {!clusters.isError && clusters.data && <><Meter value={clusters.data.total - clusters.data.uncovered} total={clusters.data.total} />{clusters.data.truncated && <p className="text-[11px] text-amber">More clusters exist beyond the read set.</p>}{clusters.data.uncovered > 0 && <p className="text-[11px] text-text-3">{clusters.data.uncovered} uncovered · <Link to="/settings" search={{ sub: "connectors" }} className={linkClass}>Inspect gaps →</Link></p>}</>}
        </Section>
        <Section title="Declared security context">
          <p className="text-xs text-text-2">{claims.isError ? "unread" : activeClaims === undefined ? "—" : `${claims.hasNextPage ? "At least " : ""}${activeClaims} declared claims`}</p>
          <p className="text-[11px] text-text-3">{me.isLoading ? "—" : me.isError ? "Fix-location gaps unread" : !admin ? "Fix-location gaps require admin access" : gaps.isError ? "Fix-location gaps unread" : !gaps.data ? "—" : `${gaps.data.truncated ? "At least " : ""}${gaps.data.gaps.length} fix-location gaps · ${gaps.data.window_days} days`}</p>
          {admin && <a href="#declare-claim" onClick={(e) => { e.preventDefault(); onDeclare?.(); }} className={linkClass}>Declare a claim or ground rule →</a>}
        </Section>
      </div>
    </div>
  );
}
