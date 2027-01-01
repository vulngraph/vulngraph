import { Fragment, useMemo, useState } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { ChevronDown, ChevronRight, Download } from "lucide-react";
import { fetchAssetsForExport, useAssetFacets, useAssetList } from "../lib/queries";
import type { AssetRow } from "../lib/api";
import { Button, Empty, ErrorNote, KevBadge, Skeleton, PageHeader, ScoreBadge } from "../components/ui";
import { useKeyboardListNav } from "../lib/useKeyboardListNav";
import { providerClass, providerLabel, providerTitle, typeMetaFor } from "../lib/assetMeta";
import { timeAgo as timeAgoBase, stripVersionSuffix } from "../lib/format";
import { assetTypeLabel } from "../lib/labels";
import { DropdownMenu } from "../components/DropdownMenu";
import { AssetDetailPanel } from "../components/AssetDetailPanel";
import { openAssistant } from "../lib/assistant";
import { downloadCSV, toCSV } from "../lib/csv";
import { assetViewToSearch, parseAssetView, rankScopeLabel, type AssetView } from "../lib/assetListParams";
import { FilterBar, KIND_PANEL_ID, KindTabs, SearchBox } from "../components/AssetFilters";
import { UncoveredClusters } from "../components/KubernetesCoverage";
import { exposureView, isExposureClaim } from "../lib/exposure";

const timeAgo = (iso?: string) => timeAgoBase(iso, "compact");

// RISK_TITLE explains the number on every row once, in the header: it is the
// worst finding's score, not a sum, which is why one KEV finding can outrank
// thousands.
const RISK_TITLE =
  "Risk is the score (0-100) of the asset's worst open finding, not a sum: one critical finding outranks many low ones. The Findings column counts its open findings.";
const FINDINGS_TITLE =
  "Open findings on the asset, and the distinct issues among them after deduplicating by CVE. A + means at least that many.";

// rankTailCaption describes a ranked order with a tail as the server orders
// it (asset service_list_tail.go): Riskiest ranks by the worst finding's
// score and its tail by the stored risk, highest first and unscored last;
// Most findings ranks by finding count and its tail is newest first.
export function rankTailCaption(order: "risk" | "findings", scope: string, truncated: boolean): string {
  const head = order === "risk" ? "riskiest first (by the worst open finding's score)" : "most open findings first";
  const tail = order === "risk" ? "by stored risk, highest first, with unscored assets last" : "newest first";
  return truncated
    ? `Ranked from ${scope}, ${head}; the ranking stopped there, so every other asset, scored or not, follows ${tail}.`
    : `Ranked from ${scope}, ${head}; the other filters narrow within those. Assets with no open findings follow, ${tail}.`;
}

export function Assets() {
  const { location } = useRouterState();
  const navigate = useNavigate();
  const view = useMemo(() => parseAssetView(location.search as Record<string, unknown>), [location.search]);
  const setView = (v: AssetView) => void navigate({ to: "/investigate/assets", search: assetViewToSearch(v) as Record<string, string> });

  const facets = useAssetFacets(view.kind);
  // The filter counts are the tab's own: while another tab's are still shown
  // (kept so the tabs stay up), the filters show none rather than those.
  const scoped = facets.data?.kind === view.kind ? facets.data : undefined;
  const list = useAssetList(view);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const first = list.data?.pages[0];
  const last = list.data?.pages[list.data.pages.length - 1];
  const accountNames = new Map((facets.data?.accounts ?? []).filter((a) => a.name).map((a) => [a.id, a.name as string]));
  const findingSelection = view.kev || view.mustFix || !!view.riskBand || view.minRisk > 0;
  const rankedOrder = view.sort === "risk" || view.sort === "findings";
  const ranked = rankedOrder || findingSelection;
  // A ranked order without a finding selection lists every other asset after
  // the ranking, newest first: the unscored assets come last, never hidden.
  const withTail = rankedOrder && !findingSelection;
  const [selected, setSelected] = useState<string | null>(null);
  const keyboard = useKeyboardListNav(items.map((a) => a.id), setSelected, !selected);
  const [exporting, setExporting] = useState(false);
  const [exportNote, setExportNote] = useState("");

  async function exportCSV() {
    setExporting(true);
    setExportNote("");
    try {
      const { rows, truncated, reason, rankTruncated } = await fetchAssetsForExport(view);
      const header = ["id", "name", "kind", "type", "provider", "account_id", "account_name", "region", "environment",
        "owner", "owner_source", "exposure", "risk_worst_finding", "open_findings", "worst_finding", "worst_finding_cve", "kev",
        "images", "hosts", "repos", "running", "last_seen"];
      const csv = rows.map((a) => [
        a.id, a.name, a.kind, a.type, providerLabel(a.provider), a.account_id ?? "", a.account_name ?? "", a.region ?? "",
        a.environment, a.owner_known ? (a.owner?.team ?? "") : "unknown", a.owner?.source ?? "",
        a.exposure_known ? (a.exposure_tier ?? "none claimed") : "unknown",
        // An unmeasured risk is an empty cell, never a 0 that reads as "no risk".
        a.risk_known ? a.max_score : "", a.risk_known ? a.finding_count : "",
        a.why?.title ?? "", a.why?.check_id ?? "", a.why_known ? String(a.why?.any_kev ?? false) : "unknown",
        a.footprint?.known ? a.footprint.images : "", a.footprint?.known ? a.footprint.hosts : "",
        a.footprint?.known ? a.footprint.repos : "", a.footprint?.running ?? "", a.last_seen,
      ]);
      downloadCSV("assets.csv", toCSV(header, csv));
      const notes: string[] = [];
      if (truncated) notes.push(`The export is incomplete: it ${reason}. Narrow the filters for the rest.`);
      if (rankTruncated) notes.push(`It covers ${rankScopeLabel(view)} only.`);
      setExportNote(notes.join(" "));
    } catch (e) {
      setExportNote(`Export failed: ${(e as Error).message}`);
    } finally {
      setExporting(false);
    }
  }

  return (
    <div>
      <div className="mb-1 flex items-start justify-between gap-4">
        <PageHeader
          title="Assets"
          subtitle="What Vulngraph inventories, by kind. An asset's risk is the score of its worst open finding (0-100); the count beside it is how many open findings it has."
        />
        <button
          onClick={() => void exportCSV()}
          disabled={exporting || items.length === 0}
          className="mt-1 flex shrink-0 items-center gap-1.5 rounded border border-border-subtle bg-bg px-2.5 py-1.5 text-[11px] text-text-3 transition-colors hover:border-teal/40 hover:text-text-2 disabled:opacity-40"
          title="Export every row matching the current search and filters as CSV"
        >
          <Download className="h-3 w-3" />
          {exporting ? "Exporting…" : "Export CSV"}
        </button>
      </div>
      {exportNote && <p className="mb-2 text-[11px] text-amber">{exportNote}</p>}

      <KindTabs view={view} facets={facets.data} failed={facets.isError} onChange={setView} />
      <div role="tabpanel" id={KIND_PANEL_ID} aria-labelledby={`asset-kind-tab-${view.kind || "all"}`}>
      <SearchBox view={view} facets={scoped} onChange={setView} />
      <FilterBar view={view} facets={scoped} onChange={setView} />
      {/* A Kubernetes list misses what runs in the clusters no Kubernetes
          connector reads inside, as list_assets' collection_gap says. */}
      {(view.type.startsWith("k8s_") || view.provider === "kubernetes") && <UncoveredClusters />}

      {ranked && (
        <p className="mb-2 text-[11px] text-text-3" role="note">
          {withTail
            ? rankTailCaption(view.sort === "findings" ? "findings" : "risk", rankScopeLabel(view), !!first?.rank_truncated)
            : first?.rank_truncated
              ? `Limited to ${rankScopeLabel(view)}: the ranking stopped there, so an asset ranked below them is not shown even when it matches the other filters.`
              : `Ranked from ${rankScopeLabel(view)}; the other filters narrow within those, and assets with no open findings are not ranked.`}
          {first?.rank_unranked_types?.includes("container_image") &&
            " Container images are ranked only by their own findings, the count their row shows: what they ship is on their packages, so open an image to see its package findings."}
        </p>
      )}

      {list.isLoading && <div aria-busy="true" aria-label="Loading assets" className="vg-table-wrap space-y-3 p-4"><span className="sr-only">Loading…</span>{Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-12 w-full" />)}</div>}
      {list.isError && <ErrorNote message={(list.error as Error).message} />}
      {!list.isLoading && !list.isError && items.length === 0 && (
        <Empty message={
          last?.scan_partial
            ? "No match in the rows read so far. Load more continues the search."
            : ranked && !withTail
              ? "No assets with open findings match. Enrichment may still be scoring findings."
              : "No assets match. Adjust the search or filters, or add a connector and sync."
        } />
      )}
      {items.length > 0 && (
        <>
        <p className="mb-2 hidden text-[11px] text-text-3 md:block">j/k to move · Enter to open</p>
        <div className="vg-table-wrap">
          {/* Fixed column widths keep every row where the header put it. Below
              the minimum width the table scrolls inside its frame; on a phone
              the optional columns drop. */}
          <table className="w-full table-fixed border-collapse text-sm md:min-w-[1200px]">
            <thead>
              <tr className="border-b border-border-subtle text-left text-[11px] uppercase tracking-wide text-text-3">
                <th className="w-[84px] px-3 py-2 font-medium" title={RISK_TITLE}>
                  <span className="cursor-help underline decoration-dotted">Risk</span>
                </th>
                <th className="px-3 py-2 font-medium">Asset</th>
                <th className="w-[104px] px-3 py-2 text-right font-medium md:w-[150px]" title={FINDINGS_TITLE}>
                  <span className="cursor-help underline decoration-dotted">Findings</span>
                </th>
                <th className="vg-col-optional w-[240px] px-3 py-2 font-medium" title="The worst open finding and what makes it urgent">Why</th>
                <th className="vg-col-optional w-[150px] px-3 py-2 font-medium">Where</th>
                <th className="vg-col-optional w-[112px] px-3 py-2 font-medium">Owner</th>
                <th className="vg-col-optional w-[72px] px-3 py-2 font-medium">Env</th>
                <th className="vg-col-optional w-[120px] px-3 py-2 font-medium">Exposure</th>
                <th className="vg-col-optional w-[64px] px-3 py-2 text-right font-medium">Seen</th>
                <th className="w-11 px-2 py-2 font-medium" />
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <AssetRowView key={a.id} a={a} accountNames={accountNames} onOpen={setSelected} active={keyboard.activeId === a.id} rowRef={keyboard.activeId === a.id ? keyboard.rowRef : undefined} />
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}
      {list.hasNextPage && (
        <div className="mt-4 flex flex-col items-center gap-1">
          <Button onClick={() => void list.fetchNextPage()} disabled={list.isFetchingNextPage}>
            {list.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
          {last?.scan_partial && (
            <span className="text-[11px] text-text-3">The environment filter reads rows in batches: this batch filled no more of the page.</span>
          )}
        </div>
      )}
      </div>

      <AssetDetailPanel assetId={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function AssetRowView({ a, accountNames, onOpen, member = false, active = false, rowRef }: {
  a: AssetRow; accountNames: Map<string, string>; onOpen: (id: string) => void; member?: boolean; active?: boolean; rowRef?: React.Ref<HTMLTableRowElement>;
}) {
  const [open, setOpen] = useState(false);
  const members = a.members ?? [];
  return (
    <Fragment>
      <tr
        ref={rowRef}
        className={`group card-hover cursor-pointer border-b border-border-subtle/40 last:border-0 ${member ? "bg-surface/40" : ""} ${active ? "ring-1 ring-teal/40 bg-surface-2" : ""}`}
        onClick={() => onOpen(a.id)}
        title="Open asset detail"
      >
        <td className="px-3 py-2 align-top"><RiskCell a={a} /></td>
        <td className="px-3 py-2 align-top">
          <NameCell a={a} member={member} open={open} onToggle={members.length ? () => setOpen((v) => !v) : undefined} />
        </td>
        <td className="px-3 py-2 text-right align-top"><FindingsCell a={a} /></td>
        <td className="vg-col-optional px-3 py-2 align-top"><WhyCell a={a} /></td>
        <td className="vg-col-optional px-3 py-2 align-top" onClick={(e) => e.stopPropagation()}>
          <WhereCell a={a} accountNames={accountNames} />
        </td>
        <td className="vg-col-optional overflow-hidden px-3 py-2 align-top"><OwnerCell a={a} /></td>
        <td className="vg-col-optional px-3 py-2 align-top">
          <span className={`text-[11px] ${a.environment === "unknown" ? "text-text-3" : "text-text-2"}`}
            title={a.environment_source ? `From ${a.environment_source}` : "No environment tag, namespace or connector declaration, or tags that disagree"}>
            {a.environment}
          </span>
        </td>
        <td className="vg-col-optional px-3 py-2 align-top"><ExposureBadge tier={a.exposure_tier} known={a.exposure_known} /></td>
        <td className="vg-col-optional px-3 py-2 text-right align-top text-[11px] tabular-nums text-text-3">{timeAgo(a.last_seen)}</td>
        <td className="px-2 py-2 align-top" onClick={(e) => e.stopPropagation()}>
          <DropdownMenu
            variant="icon"
            align="right"
            panelWidth="w-44"
            ariaLabel={`Actions for ${a.name || a.id}`}
            title="Row actions"
            items={[
              { id: "detail", label: "Detail", desc: "Open the asset detail panel" },
              { id: "ask", label: "Ask AI", desc: "Investigate this asset with AI" },
            ]}
            onSelect={(id) => (id === "detail" ? onOpen(a.id) : askAI(a))}
          />
        </td>
      </tr>
      {open && members.map((m) => (
        <AssetRowView key={m.id} a={m} accountNames={accountNames} onOpen={onOpen} member />
      ))}
    </Fragment>
  );
}

function askAI(a: AssetRow) {
  const facts = [`type: ${a.type}`, `kind: ${a.kind}`, `asset ID: ${a.id}`];
  if (a.provider) facts.push(`provider: ${a.provider}`);
  if (a.risk_known && a.max_score > 0) facts.push(`worst finding score: ${a.max_score}`);
  if (a.why?.title) facts.push(`worst finding: ${a.why.title}`);
  openAssistant({ subject: `Investigate asset: ${a.name || a.id}`, facts, question: "What is the risk? Run a graph query to find connections." });
}

function RiskCell({ a }: { a: AssetRow }) {
  if (!a.risk_known) {
    return <span className="text-[11px] text-text-3" title={a.risk_unknown_reason || "The finding rollup could not be read"}>
      {!a.risk_unknown_reason ? "unknown" : a.type === "container_image" ? "see packages" : "not scored yet"}
    </span>;
  }
  if (a.finding_count === 0) return <span className="text-[11px] text-text-3" title="No open findings">—</span>;
  return a.max_score > 0 ? <ScoreBadge score={a.max_score} band={a.risk_band} /> : (
    <span className="rounded border border-border-subtle bg-surface px-1.5 py-0.5 text-[11px] text-text-3">scoring…</span>
  );
}

// FindingsCell counts the open findings and, when deduplicating by CVE folds
// some together, the distinct issues. Each unit is unbreakable and the
// separator belongs to the second, so a narrow column wraps between the two
// and never leaves a "·" on a line of its own.
function FindingsCell({ a }: { a: AssetRow }) {
  // An image's own findings are what the list ranks it by; its packages'
  // findings are not in that count, so the cell says so.
  if (!a.risk_known && a.own_finding_count != null) {
    return (
      <span className="whitespace-nowrap text-[11px] tabular-nums text-text-2"
        title="The image's own open findings. The findings on the packages it ships are not counted here: open the image to see them.">
        {a.own_finding_count.toLocaleString()} own, not packages
      </span>
    );
  }
  if (!a.risk_known) {
    return <span className="text-[11px] text-text-3" title={a.risk_unknown_reason || "The finding rollup could not be read"}>unknown</span>;
  }
  if (a.finding_count === 0) return <span className="text-[11px] text-text-3" title="No open findings">none</span>;
  const issues = a.group?.issues_known ? a.group.issues : a.why?.issues;
  const atLeast = a.group?.issues_at_least || a.why?.issues_at_least;
  return (
    <div className="flex flex-wrap justify-end gap-x-1 text-[11px] tabular-nums text-text-3">
      <span className="whitespace-nowrap text-text-2">
        {a.finding_count.toLocaleString()} {a.finding_count === 1 ? "finding" : "findings"}
      </span>
      {issues != null && issues !== a.finding_count && (
        <span className="whitespace-nowrap" title="Distinct issues: findings deduplicated by CVE">
          · {issues.toLocaleString()}{atLeast ? "+" : ""} CVEs
        </span>
      )}
    </div>
  );
}

function NameCell({ a, member, open, onToggle }: { a: AssetRow; member: boolean; open: boolean; onToggle?: () => void }) {
  const meta = typeMetaFor(a.type);
  const Icon = meta.icon;
  const version = a.type === "package" && a.metadata?.version ? stripVersionSuffix(a.metadata.version) : "";
  return (
    <div className={`flex min-w-0 items-start gap-2 ${member ? "pl-5" : ""}`}>
      {onToggle ? (
        <button onClick={(e) => { e.stopPropagation(); onToggle(); }} className="mt-1.5 shrink-0 text-text-3 hover:text-text-2"
          aria-label={open ? "Hide the source package's other binaries" : "Show the source package's other binaries"}>
          {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
        </button>
      ) : <span className="w-3 shrink-0" />}
      <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md ${meta.bg}`}>
        <Icon className={`h-3.5 w-3.5 ${meta.color}`} />
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex min-w-0 items-center gap-1.5">
          <span className="block min-w-0 font-medium text-text transition-colors group-hover:text-teal max-md:wrap-anywhere md:truncate" title={a.name || a.id}>
            {a.group ? a.group.label : a.name || a.id}
          </span>
          {!a.group && version && <span className="shrink-0 font-mono text-[11px] text-text-3">{version}</span>}
          {a.type === "dns_record" && a.metadata?.type && (
            <span className="shrink-0 rounded border border-border-subtle bg-surface px-1 py-0 font-mono text-[11px] text-text-3">{a.metadata.type}</span>
          )}
        </span>
        <span className="flex flex-wrap items-center gap-1.5 text-[11px] text-text-3">
          <span>{meta.label || assetTypeLabel(a.type)}</span>
          {a.group && <span className="min-w-0 truncate" title={a.group.packages.join(", ")}>{a.group.packages.length} packages: {a.group.packages.join(", ")}</span>}
          <span title={providerTitle(a.provider, a.type)} className={`inline-flex rounded border px-1 text-[10px] font-medium uppercase ${providerClass(a.provider)}`}>
            {providerLabel(a.provider)}
          </span>
        </span>
        {a.matched_on && <span className="block text-[11px] text-teal">{a.matched_on}</span>}
        {a.excluded_region && (
          <span className="block text-[11px] text-amber" data-testid="excluded-region"
            title="An admin excluded this region from the connector: the row is not re-read or retired, and its findings fail no control.">
            region excluded · last known
          </span>
        )}
      </span>
    </div>
  );
}

// WhyCell is the worst finding on one line and what makes it urgent on at
// most two more: the evidence behind a must-fix class can run to a
// paragraph, so it is clamped, with all of it on hover.
function WhyCell({ a }: { a: AssetRow }) {
  if (!a.why_known) return <span className="text-[11px] text-text-3" title="The worst finding could not be read">unknown (finding read failed)</span>;
  const w = a.why;
  if (!w) return <span className="text-[11px] text-text-3">—</span>;
  const mustFix = w.must_fix_class === "must_fix";
  const kev = w.kev || w.any_kev;
  const exposed = isExposureClaim(a.exposure_tier) ? exposureView(a.exposure_tier).label : "";
  const detail = [w.check_id, kev ? "KEV" : "", mustFix ? "must fix" : "", exposed, w.must_fix_reason].filter(Boolean).join(" · ");
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <Link to="/investigate/findings/$id" params={{ id: w.finding_id }} onClick={(e) => e.stopPropagation()}
        className="truncate text-[12px] text-text hover:text-teal" title={w.title}>
        {w.title}
      </Link>
      {detail && (
        <p className="line-clamp-2 text-[11px] leading-snug text-text-3 [&>*]:mr-1" title={detail} data-testid="why-detail">
          {w.check_id && <span className="font-mono">{w.check_id}</span>}
          {kev && <KevBadge />}
          {mustFix && <span className="rounded border border-red/30 bg-red/10 px-1 text-[10px] font-semibold uppercase text-red" title="Classed must-fix from reachability, exploitability and blast evidence">must fix</span>}
          {exposed && <span className="text-orange">{exposed}</span>}
          {w.must_fix_reason && <span>{w.must_fix_reason}</span>}
        </p>
      )}
    </div>
  );
}

function WhereCell({ a, accountNames }: { a: AssetRow; accountNames: Map<string, string> }) {
  const fp = a.footprint;
  if (fp) {
    if (!fp.known) return <span className="text-[11px] text-text-3" title={fp.unknown_reason}>unknown ({fp.unknown_reason})</span>;
    const parts = a.type === "container_image"
      ? [`${fp.workloads} ${fp.workloads === 1 ? "workload" : "workloads"}`]
      : [`${fp.images} ${fp.images === 1 ? "image" : "images"}`, `${fp.hosts} ${fp.hosts === 1 ? "host" : "hosts"}`, `${fp.repos} ${fp.repos === 1 ? "repo" : "repos"}`];
    return (
      <div className="flex min-w-0 flex-col gap-0.5 text-[11px] leading-snug">
        <span className="truncate text-text-2">{a.type === "container_image" ? "Run by " : "In "}{parts.join(" · ")}</span>
        <RunningBadge running={fp.running} why={fp.running_why} />
        {fp.top.map((l) => (
          <Link key={l.id} to="/investigate/assets/$id" params={{ id: l.id }} className="truncate text-text-3 hover:text-teal" title={`${assetTypeLabel(l.type)}: ${l.name || l.id}`}>
            {l.name || l.id}
          </Link>
        ))}
      </div>
    );
  }
  const account = a.account_id ? (a.account_name || accountNames.get(a.account_id) || a.account_id) : "";
  return (
    <div className="flex min-w-0 flex-col gap-0.5 text-[11px] leading-snug">
      {account ? <span className="truncate text-text-2" title={a.account_id}>{account}</span> : <span className="text-text-3">no account</span>}
      {a.region && a.region !== "global" && <span className="truncate font-mono text-text-3" title={a.region}>{a.region}</span>}
      {(a.private_ip || a.public_ip) && <span className="truncate font-mono tabular-nums text-text-3" title={a.public_ip || a.private_ip}>{a.public_ip || a.private_ip}</span>}
    </div>
  );
}

function RunningBadge({ running, why }: { running: string; why?: string }) {
  const tone = running === "yes" ? "text-red" : running === "no" ? "text-text-2" : "text-text-3";
  return (
    <span className={tone} title={why || (running === "yes" ? "A live workload runs it" : "No live workload runs it, and the workload inventory is complete")}>
      running: {running}{running === "unknown" && why ? ` (${why})` : ""}
    </span>
  );
}

const OWNER_SOURCE: Record<string, string> = { tag: "tag", codeowners: "CODEOWNERS", iac: "IaC repo", none: "" };

function OwnerCell({ a }: { a: AssetRow }) {
  if (!a.owner_known || !a.owner) return <span className="text-[11px] text-text-3" title="The owner could not be resolved">unknown</span>;
  if (a.owner.source === "none") return <span className="text-[11px] text-text-3" title={a.owner.evidence || "No owner tag, CODEOWNERS rule or declaring repo"}>unowned</span>;
  // The Owner column is narrow: a long owner is cut with an ellipsis, never
  // drawn over the ENV and EXPOSURE cells, and the title gives it whole.
  return (
    <span className="flex min-w-0 flex-col overflow-hidden text-[11px]" title={[a.owner.team, a.owner.evidence].filter(Boolean).join(" — ")}>
      <span className="truncate text-text-2">{a.owner.team}</span>
      <span className="truncate text-text-3">from {OWNER_SOURCE[a.owner.source] ?? a.owner.source}</span>
    </span>
  );
}

// ExposureBadge names the claim in words: confirmed is "Internet-exposed",
// possible is "Possibly internet-exposed"; no claim is not "not exposed".
function ExposureBadge({ tier, known }: { tier?: string; known: boolean }) {
  if (!known) {
    return <span className="text-[11px] text-text-3" title="The exposure claims could not be read">unknown</span>;
  }
  if (!isExposureClaim(tier)) {
    return <span className="text-[11px] text-text-3" title="No exposure claim on this row; the asset page says whether it is measured as not exposed">—</span>;
  }
  const v = exposureView(tier);
  return (
    <span className="inline-flex rounded border border-orange/30 bg-orange/10 px-1 text-[11px] font-medium text-orange" title={v.title}>
      {v.label}
    </span>
  );
}
