import { useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import { DropdownMenu, type MenuItem } from "./DropdownMenu";
import { useAssetTagValues } from "../lib/queries";
import type { AssetFacets } from "../lib/api";
import { activeFilterCount, clearedFilters, DEFAULT_SORT, type AssetKind, type AssetSort, type AssetView } from "../lib/assetListParams";
import { assetTypeLabel } from "../lib/labels";
import { providerLabel } from "../lib/assetMeta";
import { exposureView } from "../lib/exposure";

// The Assets page's search, kind tabs and filter chips. Every control writes
// the view through onChange, which the page keeps in the URL.

export const SEARCH_PLACEHOLDER =
  "Search: name, ID or ARN, IP or CIDR (10.1.0.0/16), DNS name, image digest or repo:tag, package@version, org/repo";

type Props = {
  view: AssetView;
  facets?: AssetFacets;
  onChange: (v: AssetView) => void;
};

const SORTS: { id: AssetSort; label: string; desc: string }[] = [
  { id: "risk", label: "Riskiest", desc: "Worst open finding first, unscored last" },
  { id: "findings", label: "Most findings", desc: "Most open findings first" },
  { id: "name", label: "Name", desc: "A to Z" },
  { id: "last_seen", label: "Last seen", desc: "Newest first" },
];

export const KIND_PANEL_ID = "asset-kind-panel";

// FALLBACK_KINDS names the kinds (asset.KindInfos) when the facets read
// failed, so the tabs still switch the list; their counts are then unknown.
const FALLBACK_KINDS: { id: AssetKind; label: string }[] = [
  { id: "resource", label: "Cloud & infrastructure" },
  { id: "code", label: "Code" },
  { id: "software", label: "Software" },
  { id: "identity", label: "Identities" },
];

export function KindTabs({ view, facets, failed = false, onChange }: Props & { failed?: boolean }) {
  const kinds: { id: string; label: string; count?: number; definition?: string }[] =
    facets?.kinds ?? (failed ? FALLBACK_KINDS : []);
  const current = kinds.find((k) => k.id === view.kind);
  const order: (AssetKind | "")[] = [...kinds.map((k) => k.id as AssetKind), ""];
  const select = (id: AssetKind | "") => onChange({ ...view, kind: id, type: "", running: id === "software" ? view.running : "" });
  // Arrow keys move between the tabs and select, as a tablist does.
  const onKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const keys: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(e.key in keys) && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const at = order.indexOf(view.kind);
    const next = e.key === "Home" ? 0 : e.key === "End" ? order.length - 1 : (at + keys[e.key]! + order.length) % order.length;
    select(order[next]!);
    (e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next])?.focus();
  };
  const tab = (id: AssetKind | "", label: string, count?: number) => (
    <button
      key={id || "all"}
      id={`asset-kind-tab-${id || "all"}`}
      role="tab"
      aria-selected={view.kind === id}
      aria-controls={KIND_PANEL_ID}
      tabIndex={view.kind === id ? 0 : -1}
      onClick={() => select(id)}
      className={`rounded px-2.5 py-1 text-[12px] transition-colors ${
        view.kind === id ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"
      }`}
    >
      {label}
      {count != null && <span className="ml-1 tabular-nums text-text-3">{count.toLocaleString()}</span>}
    </button>
  );
  // Until the kinds arrive, the tabs are a placeholder: drawing only "All
  // kinds" and its definition misstated a page already listing one kind.
  if (!facets && !failed) {
    return (
      <div className="mb-3" aria-busy="true">
        <div role="tablist" aria-label="Asset kind" className="flex flex-wrap items-center gap-1">
          {[0, 1, 2, 3, 4].map((i) => <span key={i} className="h-6 w-24 animate-pulse rounded bg-surface-2" />)}
        </div>
        <p className="mt-1 text-[11px] text-text-3">Loading kinds…</p>
      </div>
    );
  }
  return (
    <div className="mb-3">
      <div role="tablist" aria-label="Asset kind" className="flex flex-wrap items-center gap-1" onKeyDown={onKey}>
        {kinds.map((k) => tab(k.id as AssetKind, k.label, k.count))}
        {tab("", "All kinds", facets ? facets.kinds.reduce((n, k) => n + k.count, 0) : undefined)}
      </div>
      {failed && !facets ? (
        <p role="alert" className="mt-1 text-[11px] text-amber">The kind counts could not be read; the tabs still switch the list.</p>
      ) : (
        <p className="mt-1 text-[11px] text-text-3">
          {current?.definition ?? "Every kind of asset together: resources, code, software and identities."}
        </p>
      )}
    </div>
  );
}

export function SearchBox({ view, onChange }: Props) {
  const [text, setText] = useState(view.q);
  const committed = useRef(view.q);
  useEffect(() => {
    if (view.q !== committed.current) {
      committed.current = view.q;
      setText(view.q);
    }
  }, [view.q]);
  const commit = (q: string) => {
    committed.current = q;
    onChange({ ...view, q });
  };
  return (
    <form onSubmit={(e) => { e.preventDefault(); commit(text.trim()); }} className="relative mb-2">
      <input
        aria-label="Search assets"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onBlur={() => { if (text.trim() !== committed.current) commit(text.trim()); }}
        placeholder={SEARCH_PLACEHOLDER}
        className="w-full rounded border border-border-subtle bg-bg px-3 py-1.5 pr-7 text-xs text-text outline-none focus:border-teal"
      />
      {text && (
        <button type="button" aria-label="Clear search" onClick={() => { setText(""); commit(""); }}
          className="absolute right-2 top-1/2 -translate-y-1/2 text-text-3 hover:text-text-2">✕</button>
      )}
    </form>
  );
}

// The tag menu's item ids: a value is prefixed, so the empty value never
// reads as "any value" and no value reads as a control.
const TAG_BACK = "back";
const TAG_ANY = "any";
const TAG_VALUE = "v:";

function counted(n?: number): string {
  return n == null ? "" : n.toLocaleString();
}

function toggle(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

export function FilterBar({ view, facets, onChange }: Props) {
  const set = (patch: Partial<AssetView>) => onChange({ ...view, ...patch });
  const providers = Object.entries(facets?.by_provider ?? {}).sort((a, b) => b[1] - a[1]);
  const types = Object.entries(facets?.by_type ?? {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const regions = Object.entries(facets?.by_region ?? {}).filter(([r]) => r).sort((a, b) => b[1] - a[1]);
  const accounts = facets?.accounts ?? [];
  const [tagKey, setTagKey] = useState("");
  const tagValues = useAssetTagValues(tagKey, view.kind);

  const menu = (items: MenuItem[], label: string, active: boolean, onSelect: (id: string) => void,
    opts: { searchable?: boolean; width?: string; freeEntry?: (q: string) => MenuItem } = {}) => (
    <DropdownMenu
      items={items}
      label={label}
      ariaLabel={label}
      active={active}
      onSelect={onSelect}
      searchable={opts.searchable}
      panelWidth={opts.width ?? "w-64"}
      freeEntry={opts.freeEntry}
    />
  );
  const single = <T extends string>(current: T, options: { id: T; label: string; desc?: string; meta?: string }[]): MenuItem[] =>
    options.map((o) => ({ id: o.id, label: o.label, desc: o.desc, meta: o.meta, checked: current === o.id }));

  return (
    <div className="mb-3 flex flex-wrap items-center gap-1.5">
      {menu(
        SORTS.map((s) => ({ id: s.id, label: s.label, desc: s.desc, checked: view.sort === s.id })),
        `Sort: ${SORTS.find((s) => s.id === view.sort)?.label ?? "Riskiest"}`,
        view.sort !== DEFAULT_SORT,
        (id) => set({ sort: id as AssetSort }),
      )}
      <span className="mx-0.5 h-3 w-px bg-border-subtle" />
      {menu(
        [{ id: "", label: "Every provider", checked: !view.provider },
          ...providers.map(([p, n]) => ({ id: p, label: providerLabel(p), meta: counted(n), checked: view.provider === p }))],
        `Provider: ${view.provider ? providerLabel(view.provider) : "all"}`,
        !!view.provider,
        (id) => set({ provider: id === view.provider ? "" : id }),
      )}
      {menu(
        accounts.map((a) => ({ id: a.id, label: a.name || a.id, desc: a.name ? a.id : undefined, meta: counted(a.count), checked: view.accounts.includes(a.id), keywords: a.id })),
        `Account${view.accounts.length ? ` (${view.accounts.length})` : ""}`,
        view.accounts.length > 0,
        (id) => set({ accounts: toggle(view.accounts, id) }),
        { searchable: true, width: "w-80" },
      )}
      {menu(
        regions.map(([r, n]) => ({ id: r, label: r, meta: counted(n), checked: view.regions.includes(r) })),
        `Region${view.regions.length ? ` (${view.regions.length})` : ""}`,
        view.regions.length > 0,
        (id) => set({ regions: toggle(view.regions, id) }),
        { searchable: true },
      )}
      {menu(
        [{ id: "", label: "Every type", checked: !view.type },
          ...types.map(([t, n]) => ({ id: t, label: assetTypeLabel(t), meta: counted(n), checked: view.type === t, keywords: t }))],
        `Type: ${view.type ? assetTypeLabel(view.type) : "all"}`,
        !!view.type,
        (id) => set({ type: id === view.type ? "" : id }),
        { searchable: true, width: "w-72" },
      )}
      {menu(
        single(view.environment, [
          { id: "", label: "Any environment", desc: "No counts here: the environment is classified per asset from its tags" },
          { id: "prod", label: "Production" },
          { id: "staging", label: "Staging" },
          { id: "dev", label: "Development" },
          { id: "unknown", label: "Unknown", desc: "No environment tag, namespace or connector declaration, or tags that disagree" },
        ]),
        `Environment: ${view.environment || "any"}`,
        !!view.environment,
        (id) => set({ environment: id as AssetView["environment"] }),
      )}
      {menu(
        [{ id: "", label: "Any owner", checked: !view.owner,
           desc: "Counts are owner tags; picking a team also matches what its CODEOWNERS and declaring repositories own, under any of its aliases. Type any team, CODEOWNERS or repo:org/name owner to filter by it" },
          ...(view.owner && !(facets?.owners.items ?? []).some((o) => o.value === view.owner)
            ? [{ id: view.owner, label: view.owner, checked: true }]
            : []),
          ...(facets?.owners.items ?? []).map((o) => ({ id: o.value, label: o.value, meta: counted(o.count), checked: view.owner === o.value }))],
        `Owner: ${view.owner || "any"}`,
        !!view.owner,
        (id) => set({ owner: id === view.owner ? "" : id }),
        // CODEOWNERS and declaring-repository owners are resolved per asset
        // and never counted, so the list cannot offer them: a typed team is
        // matched by the same resolution.
        { searchable: true, freeEntry: (q) => ({ id: q, label: `Owner: ${q}`, desc: "Any resolved owner: tag, CODEOWNERS or declaring repo (not counted)" }) },
      )}
      {menu(
        single(view.exposure, [
          { id: "", label: "Any exposure" },
          { id: "confirmed", label: exposureView("confirmed").label, desc: "The exposure rules confirmed a path from the internet" },
          { id: "possible", label: exposureView("possible").label, desc: "A path from the internet that may be open, not confirmed" },
          { id: "any", label: "Either" },
        ]),
        `Exposure: ${view.exposure === "confirmed" ? "internet" : view.exposure === "possible" ? "possible" : view.exposure === "any" ? "either" : "any"}`,
        !!view.exposure,
        (id) => set({ exposure: id as AssetView["exposure"] }),
      )}
      <ToggleChip label="KEV" title="Only assets with an open known-exploited (CISA KEV) finding" on={view.kev} onClick={() => set({ kev: !view.kev })} />
      <ToggleChip label="Must fix" title="Only assets with an open finding classed must-fix" on={view.mustFix} onClick={() => set({ mustFix: !view.mustFix })} />
      {menu(
        single(view.riskBand, [
          { id: "", label: "Any risk band" },
          { id: "page", label: "Top band", desc: "Worst finding is in the top score band" },
          { id: "high", label: "High band" },
          { id: "pipeline", label: "Medium band" },
          { id: "monitor", label: "Monitor" },
        ]),
        `Risk band: ${view.riskBand || "any"}`,
        !!view.riskBand,
        (id) => set({ riskBand: id as AssetView["riskBand"] }),
      )}
      {menu(
        single(view.seenWithin, [
          { id: "", label: "Any time" },
          { id: "24h", label: "Last 24 hours" },
          { id: "7d", label: "Last 7 days" },
          { id: "30d", label: "Last 30 days" },
        ]),
        `Seen: ${view.seenWithin || "any time"}`,
        !!view.seenWithin,
        (id) => set({ seenWithin: id }),
      )}
      {(view.kind === "software" || view.running) && menu(
        single(view.running, [
          { id: "", label: "Running or not" },
          { id: "yes", label: "Running", desc: "A live workload runs it (or an image that ships it)" },
          { id: "no", label: "Not running", desc: "Only in images no workload runs; needs a complete workload inventory" },
          { id: "unknown", label: "Unknown", desc: "Installed on hosts, only a repo dependency, or the workload inventory has a gap" },
        ]),
        `Running: ${view.running || "any"}`,
        !!view.running,
        (id) => set({ running: id as AssetView["running"] }),
      )}
      {menu(
        tagKey
          ? [{ id: TAG_BACK, label: "← all tag keys" },
            { id: TAG_ANY, label: `${tagKey} (any value)` },
            ...(tagValues.data?.values ?? []).map((v) => ({ id: TAG_VALUE + v.value, label: v.value === "" ? "(empty value)" : v.value, meta: counted(v.count) }))]
          : (facets?.tag_keys.items ?? []).map((k) => ({ id: k.value, label: k.value, meta: counted(k.count) })),
        tagKey ? `Tag: ${tagKey}=…` : "Add tag",
        false,
        (id) => {
          if (!tagKey) { setTagKey(id); return; }
          if (id === TAG_BACK) { setTagKey(""); return; }
          // key alone is any value; key= is the empty value, a different tag.
          const tag = id === TAG_ANY ? tagKey : `${tagKey}=${id.slice(TAG_VALUE.length)}`;
          if (!view.tags.includes(tag)) set({ tags: [...view.tags, tag] });
          setTagKey("");
        },
        { searchable: true, width: "w-72" },
      )}
      <ActiveChips view={view} facets={facets} onChange={onChange} />
    </div>
  );
}

function ToggleChip({ label, title, on, onClick }: { label: string; title: string; on: boolean; onClick: () => void }) {
  return (
    <button onClick={onClick} aria-pressed={on} title={title}
      className={`rounded border px-2 py-1 text-[11px] transition-colors ${on ? "border-red/40 bg-red/10 text-red" : "border-border-subtle bg-bg text-text-3 hover:text-text-2"}`}>
      {label}
    </button>
  );
}

// ActiveChips lists the multi-value filters (accounts, regions, tags) as
// removable chips, and clears everything at once.
function ActiveChips({ view, facets, onChange }: Props) {
  const names = new Map((facets?.accounts ?? []).map((a) => [a.id, a.name || a.id]));
  const chip = (key: string, label: string, remove: () => void) => (
    <span key={key} className="inline-flex items-center gap-1 rounded border border-teal/30 bg-teal/10 px-1.5 py-0.5 text-[11px] text-teal">
      {label}
      <button aria-label={`Remove ${label}`} onClick={remove}><X className="h-3 w-3" /></button>
    </span>
  );
  const n = activeFilterCount(view);
  return (
    <>
      {view.accounts.map((a) => chip(`a:${a}`, `account ${names.get(a) ?? a}`, () => onChange({ ...view, accounts: view.accounts.filter((x) => x !== a) })))}
      {view.regions.map((r) => chip(`r:${r}`, r, () => onChange({ ...view, regions: view.regions.filter((x) => x !== r) })))}
      {view.tags.map((t) => chip(`t:${t}`, t, () => onChange({ ...view, tags: view.tags.filter((x) => x !== t) })))}
      {view.minRisk > 0 && chip("min", `risk ≥ ${view.minRisk}`, () => onChange({ ...view, minRisk: 0 }))}
      {n > 0 && (
        <button onClick={() => onChange(clearedFilters(view))} className="text-[11px] text-text-3 underline hover:text-text-2">
          Clear {n} {n === 1 ? "filter" : "filters"}
        </button>
      )}
    </>
  );
}
