import { useCallback, useMemo, useRef, useState } from "react";
import { useNavigate, useRouterState } from "@tanstack/react-router";
import { useDriftView, useIsAdmin, type DriftViewParams } from "../lib/queries";
import type { DriftGroup } from "../lib/api";
import { Empty, ErrorNote, Loading, PageHeader } from "../components/ui";
import { AssetDetailPanel } from "../components/AssetDetailPanel";
import { DriftAnalysisPanel } from "../components/DriftAnalysisPanel";
import { FilterMenu, SearchBox, Toggle } from "../components/DriftFilters";
import { DriftTableHead, EventRow, GroupRow, KIND_CONFIG } from "../components/DriftTable";
import { HiddenPanel, HideForm } from "../components/DriftMutes";

// ── Drift ─────────────────────────────────────────────────────────────────────
// Inventory drift is its own domain (what CHANGED in the estate), not a risk
// view. Churn (autoscaler nodes, volumes, per-tenant roles) is collapsed into
// one row per kind, type, place and name pattern; every count on the page is
// the server's exact count over the window (GET /api/drift/view), never the
// length of a capped page.

const SINCE_OPTIONS = [
  { value: "1h", label: "1h" },
  { value: "6h", label: "6h" },
  { value: "24h", label: "24h" },
  { value: "72h", label: "3d" },
  { value: "168h", label: "7d" },
  { value: "720h", label: "30d" },
];

const KIND_ORDER = ["new_exposure", "changed", "removed_exposure", "new_asset"];

const PAGE = 50;

// DriftFilters is every filter, read straight off the URL so a view is
// shareable and survives a reload.
interface DriftFilters {
  since: string;
  kind: string;
  provider: string[];
  account: string[];
  region: string[];
  type: string[];
  findings: boolean;
  exposed: boolean;
  q: string;
  flat: boolean;
  hidden: boolean;
  page: number;
}

export function parseDriftFilters(sp: Record<string, unknown>): DriftFilters {
  const str = (k: string) => (sp[k] == null ? "" : String(sp[k]));
  const list = (k: string) => str(k).split(",").map((v) => v.trim()).filter(Boolean);
  const page = Number(str("page"));
  return {
    since: SINCE_OPTIONS.some((o) => o.value === str("since")) ? str("since") : "24h",
    kind: KIND_ORDER.includes(str("kind")) ? str("kind") : "",
    provider: list("provider"),
    account: list("account"),
    region: list("region"),
    type: list("type"),
    findings: str("findings") === "true",
    exposed: str("exposed") === "true",
    q: str("q"),
    flat: str("view") === "flat",
    hidden: str("show_hidden") === "true",
    page: Number.isInteger(page) && page > 0 ? page : 0,
  };
}

export function Drift() {
  const { location } = useRouterState();
  const navigate = useNavigate();
  const f = useMemo(() => parseDriftFilters(location.search as Record<string, unknown>), [location.search]);
  const searchRef = useRef(location.search as Record<string, unknown>);
  searchRef.current = location.search as Record<string, unknown>;
  const isAdmin = useIsAdmin();
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [hiding, setHiding] = useState<DriftGroup | null>(null);
  const [showRules, setShowRules] = useState(false);

  // setParams writes filters to the URL ("" / false / [] clears) and goes
  // back to the first page.
  const setParams = useCallback((updates: Record<string, string | boolean | string[]>) => {
    const next: Record<string, unknown> = { ...searchRef.current };
    for (const [k, v] of Object.entries(updates)) {
      const val = Array.isArray(v) ? v.join(",") : v;
      if (val === "" || val === false) delete next[k]; else next[k] = val;
    }
    if (!("page" in updates)) delete next.page;
    void navigate({ to: "/investigate/drift", search: next as Record<string, string> });
  }, [navigate]);
  const commitSearch = useCallback((q: string) => setParams({ q }), [setParams]);

  const params: DriftViewParams = {
    since: f.since, kind: f.kind || undefined, provider: f.provider, account: f.account, region: f.region, type: f.type,
    has_findings: f.findings, exposed: f.exposed, q: f.q || undefined, show_hidden: f.hidden,
  };
  const view = useDriftView({ ...params, view: f.flat ? "flat" : "grouped", offset: f.page * PAGE, limit: PAGE });
  const data = view.data;
  // While a new window or filter loads, data is the previous one's: its
  // counts are not this view's, so they are withheld and its rows dimmed.
  const stale = view.isPlaceholderData;
  const counted = data && !stale;
  const hits = useMemo(() => new Map((data?.mute_hits ?? []).map((h) => [h.id, h.hidden])), [data?.mute_hits]);
  const kindCount = (k: string) => data?.by_kind.find((b) => b.value === k)?.count ?? 0;
  const allKinds = data ? data.by_kind.reduce((n, b) => n + b.count, 0) : 0;
  const atLeast = data && !data.complete ? "≥ " : "";
  const filtered = f.kind || f.provider.length || f.account.length || f.region.length || f.type.length || f.findings || f.exposed || f.q;
  const rows = f.flat ? data?.events_total ?? 0 : data?.groups_total ?? 0;
  const pages = Math.ceil(rows / PAGE);

  return (
    <div>
      <PageHeader
        title="Drift"
        subtitle="Inventory changes in the window — first sightings, exposure changes and changed assets — with routine churn grouped."
      />

      <DriftAnalysisPanel since={f.since} onOpenAsset={setSelectedAssetId} />

      {/* Window, search and view */}
      <div className="mb-2 flex flex-wrap items-center gap-3">
        <div className="flex gap-1" role="group" aria-label="Window">
          {SINCE_OPTIONS.map((o) => (
            <button
              key={o.value}
              onClick={() => setParams({ since: o.value === "24h" ? "" : o.value })}
              aria-pressed={f.since === o.value}
              className={`rounded px-2.5 py-1 text-[11px] transition-colors ${f.since === o.value ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}
            >
              {o.label}
            </button>
          ))}
        </div>
        <SearchBox value={f.q} onCommit={commitSearch} />
        <div className="flex gap-1" role="group" aria-label="Layout">
          {[{ v: false, label: "Grouped" }, { v: true, label: "Flat" }].map((o) => (
            <button
              key={o.label}
              onClick={() => setParams({ view: o.v ? "flat" : "" })}
              aria-pressed={f.flat === o.v}
              className={`rounded px-2.5 py-1 text-[11px] transition-colors ${f.flat === o.v ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}
            >
              {o.label}
            </button>
          ))}
        </div>
      </div>

      {/* Kind chips: exact counts, each with the other filters applied */}
      <div className="mb-2 flex flex-wrap items-center gap-1" role="group" aria-label="Kind">
        <button
          onClick={() => setParams({ kind: "" })}
          aria-pressed={!f.kind}
          className={`rounded px-2.5 py-1 text-[12px] ${!f.kind ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}
        >
          All {counted ? `${atLeast}${allKinds.toLocaleString()}` : ""}
        </button>
        {KIND_ORDER.map((k) => {
          const cfg = KIND_CONFIG[k];
          const n = kindCount(k);
          return (
            <button
              key={k}
              onClick={() => setParams({ kind: f.kind === k ? "" : k })}
              aria-pressed={f.kind === k}
              className={`rounded px-2.5 py-1 text-[12px] ${f.kind === k ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}
            >
              <span className={`${cfg.color} font-medium`}>{cfg.icon}</span> {cfg.label}{" "}
              <span className={`tabular-nums ${n > 0 && k !== "new_asset" ? `${cfg.color} font-semibold` : ""}`}>{counted ? `${atLeast}${n.toLocaleString()}` : ""}</span>
            </button>
          );
        })}
      </div>

      {/* Facet filters */}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <FilterMenu label="Provider" facets={data?.facets.providers ?? []} selected={f.provider} onChange={(v) => setParams({ provider: v })} format={(v) => v.toUpperCase()} />
        <FilterMenu label="Account" facets={data?.facets.accounts ?? []} selected={f.account} onChange={(v) => setParams({ account: v })} />
        <FilterMenu label="Region" facets={data?.facets.regions ?? []} selected={f.region} onChange={(v) => setParams({ region: v })} />
        <FilterMenu label="Asset type" facets={data?.facets.asset_types ?? []} selected={f.type} onChange={(v) => setParams({ type: v })} />
        <Toggle checked={f.findings} onChange={(v) => setParams({ findings: v })}>Has findings</Toggle>
        <Toggle checked={f.exposed} onChange={(v) => setParams({ exposed: v })}>Exposure only</Toggle>
        {filtered && (
          <button
            className="text-[11px] text-text-3 hover:text-text"
            onClick={() => setParams({ kind: "", provider: [], account: [], region: [], type: [], findings: false, exposed: false, q: "" })}
          >
            Clear filters
          </button>
        )}
      </div>

      {stale && (
        <p role="status" className="mb-2 text-[12px] text-text-3">
          Updating… the counts and rows below are the previous view's until this one loads.
        </p>
      )}
      {/* Totals and what is hidden: a hidden change is always counted */}
      {counted && (
        <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-text-3">
          {/* total never includes hidden changes; Hidden (N) counts them apart */}
          <span>
            <span className="font-medium text-text-2">{atLeast}{data.total.toLocaleString()}</span> change{data.total !== 1 ? "s" : ""}
            {filtered ? " matching the filters" : ""}
            {f.hidden && data.hidden > 0 ? `, plus ${data.hidden.toLocaleString()} hidden shown` : ""}
            {!f.flat && <> · <span className="font-medium text-text-2">{data.groups_total.toLocaleString()}</span> row{data.groups_total !== 1 ? "s" : ""}</>}
          </span>
          <button className="hover:text-text" onClick={() => setShowRules((s) => !s)} aria-expanded={showRules}>
            Hidden ({atLeast}{data.hidden.toLocaleString()}) ▾
          </button>
          {(data.hidden > 0 || f.hidden) && (
            <Toggle checked={f.hidden} onChange={(v) => setParams({ show_hidden: v })}>Show hidden</Toggle>
          )}
          {!data.complete && (
            <span className="text-amber">
              The window holds more than {data.window_ceiling.toLocaleString()} changes; counts cover the newest of them. Narrow the window to count them all.
            </span>
          )}
        </div>
      )}

      {showRules && <HiddenPanel hits={hits} canEdit={isAdmin} />}
      {hiding && <HideForm key={hiding.key} group={hiding} since={f.since} onDone={() => setHiding(null)} />}

      {view.isLoading && <Loading />}
      {view.isError && <ErrorNote message="Could not load drift changes." />}
      {counted && rows === 0 && (
        <Empty
          message={
            filtered || data.hidden > 0
              ? `No changes match${data.hidden > 0 ? ` (${data.hidden.toLocaleString()} hidden by rules)` : ""}.`
              : "No inventory changes in this window. Connect a source and run a sync to start tracking drift."
          }
        />
      )}

      {data && rows > 0 && (
        <div className={`glass overflow-x-auto rounded-xl ${stale ? "opacity-50" : ""}`} aria-busy={stale}>
          <table className="w-full table-fixed">
            <DriftTableHead />
            <tbody>
              {f.flat
                ? data.events.map((ev) => <EventRow key={`${ev.kind}:${ev.asset_id}`} ev={ev} onOpenAsset={setSelectedAssetId} />)
                : data.groups.map((g) => (
                  <GroupRow key={g.key} group={g} base={params} onOpenAsset={setSelectedAssetId} onHide={setHiding} canHide={isAdmin} />
                ))}
            </tbody>
          </table>
        </div>
      )}

      {pages > 1 && (
        <div className="mt-2 flex items-center gap-3 text-[12px] text-text-3">
          <button disabled={f.page === 0} onClick={() => setParams({ page: f.page > 1 ? String(f.page - 1) : "" })} className="hover:text-text disabled:opacity-40">← Prev</button>
          <span>Page {f.page + 1} of {pages}</span>
          <button disabled={f.page + 1 >= pages} onClick={() => setParams({ page: String(f.page + 1) })} className="hover:text-text disabled:opacity-40">Next →</button>
        </div>
      )}

      <AssetDetailPanel assetId={selectedAssetId} onClose={() => setSelectedAssetId(null)} />
    </div>
  );
}
