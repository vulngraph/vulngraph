import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import type { GraphViewEdge, GraphViewNode } from "../GraphView";
import { NetworkCell } from "../NetworkCell";
import { KevBadge } from "../ui";
import { useAssetFindingCounts } from "../../lib/queries";
import { bandLabel, scoreToBand, scoreTone } from "../../lib/format";
import { shortenLabel, typeLabel } from "./labels";

// GraphTable is the list view of a graph result: one row per node, with the
// relationships the result holds for it, and a second tab listing every
// relationship. It takes the graph's own filter, so the chips and search box
// narrow both views the same way.

export const TABLE_PAGE_SIZE = 50;

type Tab = "nodes" | "edges";
const TABS: Tab[] = ["nodes", "edges"];

type NodeSortKey = "name" | "type" | "provider" | "account" | "region" | "risk" | "graphScore" | "findings" | "rels";
type EdgeSortKey = "from" | "rel" | "to";
type Sort<K> = { key: K; dir: 1 | -1 } | null;

type Rel = { rel: string; dir: "out" | "in"; other: GraphViewNode };

const RISK_TITLE = "Worst finding: the highest score among the node's open findings, as of the last graph refresh, with its band.";
const GRAPH_RISK_TITLE = "Graph risk: the node's risk score after propagation along its graph paths (n.score). Not the finding score the Assets page shows.";
const FINDINGS_TITLE = "Open findings on the asset, read live from the finding store.";

function assetHref(id: string): string {
  return `/investigate/assets/${encodeURIComponent(id)}`;
}

function compare(a: string | number | undefined, b: string | number | undefined, dir: 1 | -1): number {
  if (a === b) return 0;
  if (a === undefined || a === "") return 1;
  if (b === undefined || b === "") return -1;
  if (typeof a === "number" && typeof b === "number") return (a - b) * dir;
  return String(a).localeCompare(String(b)) * dir;
}

function nextSort<K>(prev: Sort<K>, key: K): Sort<K> {
  return prev?.key === key ? (prev.dir === 1 ? { key, dir: -1 } : null) : { key, dir: 1 };
}

function SortHeader<K extends string>({ k, label, sort, onSort, title }: { k: K; label: string; sort: Sort<K>; onSort: (k: K) => void; title?: string }) {
  const arrow = sort?.key === k ? (sort.dir === 1 ? " ▲" : " ▼") : "";
  return (
    <th aria-sort={sort?.key === k ? (sort.dir === 1 ? "ascending" : "descending") : undefined}>
      <button onClick={() => onSort(k)} title={title}
        className="flex w-full items-center gap-1 px-3 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-text-3 hover:text-text-2">
        {label}{arrow}
      </button>
    </th>
  );
}

function Pager({ page, total, onPage }: { page: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / TABLE_PAGE_SIZE));
  if (pages <= 1) return null;
  const from = page * TABLE_PAGE_SIZE + 1;
  const to = Math.min(total, (page + 1) * TABLE_PAGE_SIZE);
  return (
    <div className="flex items-center justify-end gap-2 px-3 py-2 text-[11px] text-text-3">
      <span>{from}–{to} of {total}</span>
      <button disabled={page === 0} onClick={() => onPage(page - 1)}
        className="rounded border border-border-subtle px-2 py-0.5 hover:bg-surface-3 disabled:opacity-40">Prev</button>
      <button disabled={page >= pages - 1} onClick={() => onPage(page + 1)}
        className="rounded border border-border-subtle px-2 py-0.5 hover:bg-surface-3 disabled:opacity-40">Next</button>
    </div>
  );
}

function NodeLink({ node, real, onOpen }: { node: GraphViewNode; real: boolean; onOpen?: (id: string) => void }) {
  const name = node.label || node.id;
  if (!real) return <span className="font-medium text-text-2" title={node.id}>{name}</span>;
  function click(e: MouseEvent<HTMLAnchorElement>) {
    if (!onOpen || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    e.preventDefault();
    onOpen(node.id);
  }
  return (
    <a href={assetHref(node.id)} onClick={click} title={node.id} className="font-medium text-text hover:text-teal hover:underline">
      {name}
    </a>
  );
}

function RiskCell({ risk }: { risk?: number }) {
  if (risk === undefined) return <span className="text-text-3" title="Risk not measured: the finding rollup could not be read">?</span>;
  if (risk <= 0) return null;
  const band = bandLabel(scoreToBand(risk));
  return (
    <span className={`tabular-nums font-medium ${scoreTone(risk)}`}>
      {risk}{band && <span className="ml-1 text-[11px] font-normal">{band}</span>}
    </span>
  );
}

function RelsCell({ rels, onOpen, real }: { rels: Rel[]; onOpen?: (id: string) => void; real: (id: string) => boolean }) {
  const [all, setAll] = useState(false);
  if (rels.length === 0) return null;
  const shown = all ? rels : rels.slice(0, 3);
  return (
    <ul className="space-y-0.5">
      {shown.map((r, i) => (
        <li key={i} className="whitespace-nowrap text-[11px] text-text-2">
          {r.dir === "out" ? (
            <><span className="text-teal">{r.rel}</span> → <NodeLink node={{ ...r.other, label: shortenLabel(r.other.label || r.other.id) }} real={real(r.other.id)} onOpen={onOpen} /></>
          ) : (
            <>← <span className="text-teal">{r.rel}</span> <NodeLink node={{ ...r.other, label: shortenLabel(r.other.label || r.other.id) }} real={real(r.other.id)} onOpen={onOpen} /></>
          )}
        </li>
      ))}
      {rels.length > 3 && (
        <li>
          <button onClick={() => setAll((v) => !v)} className="text-[11px] text-text-3 underline hover:text-text-2">
            {all ? "fewer" : `+${rels.length - 3} more`}
          </button>
        </li>
      )}
    </ul>
  );
}

export function GraphTable({
  nodes,
  edges,
  passes,
  synthetic,
  onOpen,
}: {
  nodes: GraphViewNode[];
  edges: GraphViewEdge[];
  passes: (n: GraphViewNode | undefined) => boolean;
  // synthetic are ids the canvas drew without an asset behind them (the
  // internet sentinel, an endpoint the query did not return): no asset page,
  // no findings lookup.
  synthetic: Set<string>;
  onOpen?: (id: string) => void;
}) {
  const [tab, setTab] = useState<Tab>("nodes");
  const [nodeSort, setNodeSort] = useState<Sort<NodeSortKey>>(null);
  const [edgeSort, setEdgeSort] = useState<Sort<EdgeSortKey>>({ key: "rel", dir: 1 });
  const [page, setPage] = useState(0);

  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const real = (id: string) => !synthetic.has(id);

  const visible = useMemo(() => nodes.filter((n) => passes(n)), [nodes, passes]);
  const visibleIds = useMemo(() => new Set(visible.map((n) => n.id)), [visible]);
  const visibleEdges = useMemo(
    () => edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target)),
    [edges, visibleIds],
  );

  const relsOf = useMemo(() => {
    const m = new Map<string, Rel[]>();
    const add = (id: string, r: Rel) => (m.get(id) ?? m.set(id, []).get(id)!).push(r);
    for (const e of visibleEdges) {
      const src = nodeById.get(e.source);
      const dst = nodeById.get(e.target);
      const rel = e.rel || e.label || "related";
      if (src && dst) {
        add(src.id, { rel, dir: "out", other: dst });
        add(dst.id, { rel, dir: "in", other: src });
      }
    }
    return m;
  }, [visibleEdges, nodeById]);

  const assetIds = useMemo(() => nodes.map((n) => n.id).filter((id) => !synthetic.has(id)), [nodes, synthetic]);
  const counts = useAssetFindingCounts(assetIds);
  const countData = counts.data;
  // A count whose rollup is not the asset's risk (a container image, whose
  // findings sit on the packages it ships) is unknown, never a clean 0.
  const findingsOf = useMemo(
    () => (id: string): number | undefined => {
      if (!countData?.known) return undefined;
      const c = countData.byId.get(id);
      if (c && !c.risk_known) return undefined;
      return c?.finding_count ?? 0;
    },
    [countData],
  );
  const unknownWhy = (id: string): string =>
    (countData?.known && countData.byId.get(id)?.risk_unknown_reason) || "Finding counts could not be read";

  const hasGraphScore = nodes.some((n) => n.graphScore !== undefined);
  const hasAddress = nodes.some((n) => n.network !== undefined || n.addressUnknown);

  // A new filter or result starts at the first page.
  useEffect(() => setPage(0), [visible.length, tab]);

  const sortedNodes = useMemo(() => {
    if (!nodeSort) return visible;
    const { key, dir } = nodeSort;
    const val = (n: GraphViewNode): string | number | undefined => {
      switch (key) {
        case "name": return (n.label || n.id).toLowerCase();
        case "type": return n.sub;
        case "provider": return n.provider;
        case "account": return n.account;
        case "region": return n.region;
        case "risk": return n.risk;
        case "graphScore": return n.graphScore;
        case "findings": return findingsOf(n.id);
        case "rels": return relsOf.get(n.id)?.length ?? 0;
      }
    };
    return [...visible].sort((a, b) => compare(val(a), val(b), dir));
  }, [visible, nodeSort, relsOf, findingsOf]);

  const sortedEdges = useMemo(() => {
    if (!edgeSort) return visibleEdges;
    const { key, dir } = edgeSort;
    const name = (id: string) => (nodeById.get(id)?.label || id).toLowerCase();
    const val = (e: GraphViewEdge) => (key === "from" ? name(e.source) : key === "to" ? name(e.target) : e.rel || e.label || "");
    return [...visibleEdges].sort((a, b) => compare(val(a), val(b), dir));
  }, [visibleEdges, edgeSort, nodeById]);

  const idBase = useId();
  const tabRefs = useRef<Record<Tab, HTMLButtonElement | null>>({ nodes: null, edges: null });
  // Arrow keys move between the tabs (WAI-ARIA tabs pattern).
  function onTabKey(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const i = TABS.indexOf(tab);
    const next = e.key === "Home" ? 0 : e.key === "End" ? TABS.length - 1 : (i + (e.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length;
    setTab(TABS[next]);
    tabRefs.current[TABS[next]]?.focus();
  }

  const pageNodes = sortedNodes.slice(page * TABLE_PAGE_SIZE, (page + 1) * TABLE_PAGE_SIZE);
  const pageEdges = sortedEdges.slice(page * TABLE_PAGE_SIZE, (page + 1) * TABLE_PAGE_SIZE);

  return (
    <div className="rounded-lg border border-border-subtle">
      <div className="flex flex-wrap items-center gap-2 border-b border-border-subtle px-2 py-1.5">
        <div role="tablist" aria-label="Result table" onKeyDown={onTabKey} className="flex items-center gap-1">
          {TABS.map((t) => (
            <button key={t} ref={(el) => { tabRefs.current[t] = el; }} role="tab" id={`${idBase}-${t}-tab`}
              aria-selected={tab === t} aria-controls={`${idBase}-${t}-panel`} tabIndex={tab === t ? 0 : -1}
              onClick={() => setTab(t)}
              className={`rounded px-2 py-0.5 text-[11px] ${tab === t ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}>
              {t === "nodes" ? `Nodes (${visible.length})` : `Relationships (${visibleEdges.length})`}
            </button>
          ))}
        </div>
        {counts.isError && <span className="ml-auto text-[11px] text-amber">Finding counts could not be loaded</span>}
        {counts.data && !counts.data.known && <span className="ml-auto text-[11px] text-amber">Finding counts unmeasured: the finding store could not be read</span>}
      </div>

      <div role="tabpanel" id={`${idBase}-${tab}-panel`} aria-labelledby={`${idBase}-${tab}-tab`}>
      {tab === "nodes" ? (
        visible.length === 0 ? (
          <p className="px-3 py-6 text-center text-[11px] text-text-3">No nodes match the filter.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-border-subtle bg-surface">
                  <SortHeader k="name" label="Name" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="type" label="Type" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="provider" label="Provider" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="account" label="Account" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="region" label="Region" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="risk" label="Worst finding" title={RISK_TITLE} sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  {hasGraphScore && <SortHeader k="graphScore" label="Graph risk" title={GRAPH_RISK_TITLE} sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />}
                  <SortHeader k="findings" label="Findings" title={FINDINGS_TITLE} sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  <SortHeader k="rels" label="Relationships" sort={nodeSort} onSort={(k) => setNodeSort((p) => nextSort(p, k))} />
                  {hasAddress && <th className="px-3 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-text-3">Address</th>}
                  <th className="px-3 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-text-3">Signals</th>
                </tr>
              </thead>
              <tbody>
                {pageNodes.map((n) => {
                  const f = real(n.id) ? findingsOf(n.id) : undefined;
                  return (
                    <tr key={n.id} className="border-b border-border-subtle align-top odd:bg-surface/40">
                      <td className="max-w-xs px-3 py-2">
                        <NodeLink node={n} real={real(n.id)} onOpen={onOpen} />
                        {n.label && n.label !== n.id && <div className="truncate font-mono text-[11px] text-text-3" title={n.id}>{n.id}</div>}
                      </td>
                      <td className="px-3 py-2 text-text-2">{n.sub ? typeLabel(n.sub) : ""}</td>
                      <td className="px-3 py-2">
                        {n.provider && <span className="rounded border border-border-subtle px-1.5 py-0.5 text-[11px] uppercase text-text-3">{n.provider}</span>}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-text-3">{n.account ?? ""}</td>
                      <td className="px-3 py-2 text-text-3">{n.region ?? ""}</td>
                      <td className="px-3 py-2">
                        {real(n.id) ? <RiskCell risk={n.risk} /> : <span className="text-text-3" title="Not an asset: it has no findings">—</span>}
                      </td>
                      {hasGraphScore && (
                        <td className="px-3 py-2">
                          {(n.graphScore ?? 0) > 0 && <span className={`tabular-nums font-medium ${scoreTone(n.graphScore ?? 0)}`}>{n.graphScore}</span>}
                        </td>
                      )}
                      <td className="px-3 py-2 tabular-nums text-text-2">
                        {!real(n.id) ? "" : counts.isPending ? <span className="text-text-3">…</span> : f === undefined ? <span className="text-text-3" title={unknownWhy(n.id)}>?</span> : f}
                      </td>
                      <td className="px-3 py-2"><RelsCell rels={relsOf.get(n.id) ?? []} onOpen={onOpen} real={real} /></td>
                      {hasAddress && (
                        <td className="px-3 py-2">
                          {n.addressUnknown && !n.network?.public_ip && !n.network?.domain
                            ? <span className="text-[11px] text-text-3" title="Address lookup failed">unknown</span>
                            : <NetworkCell a={n.network ?? {}} />}
                        </td>
                      )}
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap gap-1">
                          {n.toxicCombo && <span className="rounded border border-red/30 bg-red/10 px-1 py-0.5 text-[11px] text-red">toxic</span>}
                          {n.exposed && <span className="rounded border border-orange/30 bg-orange/10 px-1 py-0.5 text-[11px] text-orange">exposed</span>}
                          {n.hasKev && <KevBadge />}
                          {n.exploitable && <span className="rounded border border-red/30 bg-red/10 px-1 py-0.5 text-[11px] text-red">exploitable</span>}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <Pager page={page} total={sortedNodes.length} onPage={setPage} />
          </div>
        )
      ) : visibleEdges.length === 0 ? (
        <p className="px-3 py-6 text-center text-[11px] text-text-3">No relationships between the nodes shown.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px]">
            <thead>
              <tr className="border-b border-border-subtle bg-surface">
                <SortHeader k="from" label="From" sort={edgeSort} onSort={(k) => setEdgeSort((p) => nextSort(p, k))} />
                <SortHeader k="rel" label="Relationship" sort={edgeSort} onSort={(k) => setEdgeSort((p) => nextSort(p, k))} />
                <SortHeader k="to" label="To" sort={edgeSort} onSort={(k) => setEdgeSort((p) => nextSort(p, k))} />
              </tr>
            </thead>
            <tbody>
              {pageEdges.map((e, i) => {
                const src = nodeById.get(e.source);
                const dst = nodeById.get(e.target);
                return (
                  <tr key={`${e.source}|${e.target}|${e.label}|${i}`} className="border-b border-border-subtle odd:bg-surface/40">
                    <td className="max-w-xs truncate px-3 py-1.5">{src ? <NodeLink node={src} real={real(src.id)} onOpen={onOpen} /> : e.source}</td>
                    <td className="px-3 py-1.5"><span className="rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-teal">{e.rel || e.label}</span></td>
                    <td className="max-w-xs truncate px-3 py-1.5">{dst ? <NodeLink node={dst} real={real(dst.id)} onOpen={onOpen} /> : e.target}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <Pager page={page} total={sortedEdges.length} onPage={setPage} />
        </div>
      )}
      </div>
    </div>
  );
}
