import { useState, useEffect, useMemo, useRef } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { ChevronRight, ChevronDown, ExternalLink, EyeOff } from "lucide-react";
import type { Finding, FindingCluster } from "../lib/api";
import {
  useFindingClusters,
  useFinding,
  useFindings,
  useFindingSummary,
  useIsAdmin,
  useSuppressFinding,
  useUnsuppressFinding,
  useBulkSuppress,
  type FindingFilter,
} from "../lib/queries";
import { Button, Empty, ErrorNote, Field, KevBadge, Loading, PageHeader, ScoreBadge } from "../components/ui";
import { openAssistant } from "../lib/assistant";
import { StartHereView } from "../components/StartHereView";
import { MustFixView } from "../components/MustFixView";
import { ExposureEvidence, FindingDetailPanel } from "../components/FindingDetailPanel";
import { BulkSuppressBar } from "../components/BulkSuppressBar";
import { ExceptionExpiredBadge, ExpiryPicker } from "../components/SuppressionExpiry";
import { expiryBounds, expiryToISO } from "../lib/expiry";
import { useInfiniteSentinel } from "../lib/useInfiniteSentinel";
import { MustFixBadge, MustFixLegend, StalenessNote } from "../components/MustFixBadge";
import { FINDING_SOURCES, assetTypeLabel, factorLabel, sourceLabel } from "../lib/labels";
import { SCORE_THRESHOLDS, bandAtLeast, bandLabel, bandTone, shortenId } from "../lib/format";
import { EnvironmentBadge, ExportFindingsButton, OwnerBadge, OwnerEnvFilters } from "../components/Ownership";
import { clusterFixText } from "../lib/findingLinks";
import { canAssumeText, detectionRows } from "../lib/findingSignals";
import { foldSourceSiblings, siblingNote } from "../lib/findingSiblings";
import { useKeyboardListNav } from "../lib/useKeyboardListNav";

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// Labels/colors come from lib/format.ts's bandLabel/bandTone rather than a
// second hardcoded copy — "All" is the one filter-only value with no
// wire-level band. Each label names a score band, so it cannot be read as the
// severity a finding's badge shows.
const BANDS: { value: string; label: string; color?: string; title?: string }[] = [
  { value: "", label: "All" },
  ...(["page", "high", "pipeline"] as const).map((b) => ({
    value: b,
    label: capitalize(bandLabel(b)),
    color: bandTone(b),
    title: `Risk score ${SCORE_THRESHOLDS[b]} or above — the score band, not the detection severity`,
  })),
  // Monitor is the band itself, not "at or above": Home's lower-risk tile
  // opens it, and its chip shows the filter is on.
  {
    value: "monitor",
    label: capitalize(bandLabel("monitor")),
    title: `Risk score under ${SCORE_THRESHOLDS.pipeline} — the monitor band only, not the detection severity`,
  },
];

// A band filter keeps findings at or above the chosen band, in both views.
type FilterBand = "page" | "high" | "pipeline";
function isFilterBand(band: string): band is FilterBand {
  return band === "page" || band === "high" || band === "pipeline";
}

// Every source the Go tree can produce, from the one label map.
const SOURCES = [
  { value: "", label: "All sources" },
  ...Object.entries(FINDING_SOURCES).map(([value, label]) => ({ value, label })),
];

const PROVIDERS = [
  { value: "", label: "All providers" },
  { value: "aws", label: "AWS" },
  { value: "azure", label: "Azure" },
  { value: "cloudflare", label: "Cloudflare" },
  { value: "gcp", label: "GCP" },
  { value: "github", label: "GitHub" },
  { value: "google", label: "Google Workspace" },
  { value: "kubernetes", label: "K8s" },
  { value: "oci", label: "OCI" },
  { value: "okta", label: "Okta" },
  // Findings no provider rule resolves: shown here rather than under none.
  { value: "unknown", label: "Unknown provider" },
];

// Finding categories (types) by check — lets users filter out dominant
// categories (e.g. RBAC/privesc that flood the list) to surface other types.
// The server defines which checks each one covers
// (internal/app/finding/repo_check_filters.go); this list only labels them.
const CATEGORIES = [
  { value: "", label: "All types" },
  { value: "privesc", label: "Privilege escalation" },
  { value: "k8s", label: "Kubernetes" },
  { value: "exposure", label: "Internet exposure" },
  { value: "dns", label: "DNS & takeover" },
  { value: "cert", label: "Certificates" },
  { value: "vulnerability", label: "Vulnerabilities" },
  { value: "network", label: "Network access" },
  { value: "audit", label: "Audit & logging" },
];

// isCVE returns true if the check_id looks like a CVE identifier.
function isCVE(checkID: string): boolean {
  return /^CVE-\d{4}-\d+$/i.test(checkID);
}

export type FindingView = "urgent" | "quickWins" | "all";

export const FINDING_VIEWS: { id: FindingView; label: string }[] = [
  { id: "urgent",    label: "Urgent" },
  { id: "quickWins", label: "Quick wins" },
  { id: "all",       label: "All" },
];

// ?view= aliases. The old tab names (mustFix, startHere) map to the tabs that
// replaced them, so a saved link still lands where it pointed.
// signals/hygiene/timeline are the All view with a filter or a sort applied, so
// they map onto All plus the filter they name. (Drift is its own route;
// ?view=drift lands on All.)
const VIEW_ALIASES: Record<string, { view: FindingView; band?: string; sort?: FindingSort }> = {
  mustFix:   { view: "urgent" },
  mustfix:   { view: "urgent" },
  startHere: { view: "quickWins" },
  starthere: { view: "quickWins" },
  signals:   { view: "all", band: "high" },   // High and above
  hygiene:   { view: "all", sort: "detected" },
  timeline:  { view: "all", sort: "detected" },
  drift:     { view: "all" },
};

type FindingSort = "score" | "detected";

const SORTS: { value: FindingSort; label: string }[] = [
  { value: "score",    label: "Score" },
  { value: "detected", label: "Newest" },
];

// Filters derived from the URL. The URL is the single source of truth — there is
// no mirrored component state to drift out of sync with it.
type Filters = {
  view: FindingView;
  // viewNamed: the URL named a view (or an alias). An unnamed view is the
  // default, which resolveView settles once the Urgent count is known.
  viewNamed: boolean;
  band: string;
  source: string;
  provider: string;
  category: string;
  owner: string;
  environment: string;
  q: string;
  // checks is an exact check_id set (comma-separated in the URL): a link that
  // counts several checks lands on exactly those, never a substring search.
  checks: string[];
  // ids is an exact finding id set: a link from a set that counts findings
  // (a queue cluster, an escalation hotspot) lands on exactly those.
  ids: string[];
  // cluster is a review-queue cluster key: the server resolves it to exactly
  // the findings the queue card counts, whatever their number.
  cluster: string;
  // live keeps one check's live evidence (no IaC declaration), as a
  // compliance control counts it.
  live: boolean;
  // mustFixClass is one urgency class (the URL's `class`), listed as
  // instances: an Urgent empty state links its elevated set here.
  mustFixClass: string;
  sort: FindingSort;
  grouped: boolean;
};

// LIST_FILTER_KEYS are the filters a deep link into Findings can name.
const LIST_FILTER_KEYS = ["band", "source", "provider", "category", "owner", "environment", "q", "checks", "ids", "cluster", "live", "class"];

// parseFilters reads every filter off the router's parsed search object (NOT the
// raw query string: the router JSON-encodes values, so a literal "0" round-trips
// as %220%22), applying the ?view= alias mapping so an alias lands somewhere
// equivalent.
export function parseFilters(sp: Record<string, unknown>): Filters {
  const str = (k: string) => (sp[k] == null ? "" : String(sp[k]));
  const raw = str("view");
  const alias = VIEW_ALIASES[raw];
  // A link that names a filter but no view opens All: Urgent and Quick wins
  // are pre-filtered worklists, so landing on either could hide what the link
  // named.
  const filtered = LIST_FILTER_KEYS.some((k) => str(k) !== "");
  const named: FindingView | undefined =
    alias?.view ?? (raw === "urgent" || raw === "quickWins" || raw === "all" ? raw : undefined);
  const sortParam = str("sort");
  return {
    view: named ?? (filtered ? "all" : "urgent"),
    viewNamed: named !== undefined || filtered,
    band: str("band") || alias?.band || "",
    source: str("source"),
    provider: str("provider"),
    category: str("category"),
    owner: str("owner"),
    environment: str("environment"),
    q: str("q"),
    checks: str("checks").split(",").map((c) => c.trim()).filter(Boolean),
    ids: str("ids").split(",").map((c) => c.trim()).filter(Boolean),
    cluster: str("cluster"),
    live: str("live") === "true",
    mustFixClass: str("class"),
    sort: sortParam === "detected" ? "detected" : sortParam === "score" ? "score" : alias?.sort ?? "score",
    grouped: str("grouped") !== "false",
  };
}

// resolveView settles an unnamed view: Urgent, unless it is known to be empty,
// when All is the default (an empty Urgent tab is not where to start).
export function resolveView(f: Filters, urgentCount: number | undefined): FindingView {
  if (f.viewNamed) return f.view;
  return urgentCount === 0 ? "all" : "urgent";
}

// tabCount is a tab label's count, or nothing while the count is unknown.
function tabCount(n: number | undefined): string {
  return n === undefined ? "" : ` (${n.toLocaleString()})`;
}

export function Findings() {
  const { location } = useRouterState();
  const navigate = useNavigate();
  // Every filter is read straight off the URL, so a findings view is fully
  // shareable/bookmarkable and survives reload. No filter may also live in
  // useState mirrored from the URL: that is two sources of truth for one value.
  const f = useMemo(() => parseFilters(location.search as Record<string, unknown>), [location.search]);
  // The tab counts are the summary's: Urgent is the must_fix class, Quick wins
  // the open findings classed safe to fix at or above the pipeline band, the
  // same predicates the tabs list.
  const summary = useFindingSummary();
  const counts: Record<FindingView, number | undefined> = {
    // No class breakdown is unknown, not an empty Urgent set.
    urgent: summary.data?.by_must_fix_class ? summary.data.by_must_fix_class.must_fix ?? 0 : undefined,
    quickWins: summary.data?.quick_wins,
    all: summary.data?.total,
  };
  const view = resolveView(f, counts.urgent);
  const { band, source, provider, category, owner, environment, q, checks, ids, cluster, live, sort, grouped } = f;
  // Owner/environment filter server-side on the instance list; the grouped view
  // is built from per-check clusters that carry no owner, so either filter
  // lists instances rather than silently ignoring it.
  const mustFixClass = f.mustFixClass;
  // An exact id set or one check's live evidence lists instances too: a
  // cluster is per check and would widen them back.
  const routed = !!(owner || environment || mustFixClass || ids.length > 0 || cluster || live);

  // Latest parsed search, so a setParam called from a debounced callback doesn't
  // write from a closure that captured an older location.
  const searchRef = useRef(location.search as Record<string, unknown>);
  searchRef.current = location.search as Record<string, unknown>;
  const viewRef = useRef(view);
  viewRef.current = view;

  // setParams updates one or more filters in the URL ("" clears) and navigates.
  function setParams(updates: Record<string, string | boolean>) {
    const next: Record<string, unknown> = { ...searchRef.current };
    for (const [key, value] of Object.entries(updates)) {
      if (value === "") delete next[key]; else next[key] = value;
    }
    // A filtered URL without a view opens All (parseFilters), so a filter set
    // on a tab the URL does not name writes the tab to stay on it.
    if (next.view == null && LIST_FILTER_KEYS.some((k) => next[k] != null && next[k] !== "")) {
      next.view = viewRef.current;
    }
    void navigate({ to: "/investigate/findings", search: next as Record<string, string> });
  }
  function setParam(key: string, value: string | boolean) {
    setParams({ [key]: value });
  }

  // Every tab applies the toolbar's filters on the server, so changing one
  // keeps the tab the reader is on (setParam, not a switch to All).
  // The band pills and an exact check set apply on All only; a worklist tab
  // says so rather than dropping them silently.
  const exactSet = checks.length > 0 || ids.length > 0 || !!cluster || live;
  const allOnly = view !== "all" && (isFilterBand(band) || exactSet);
  const shared = { source, provider, category, owner, environment, q };

  // A chosen tab always names itself: the default depends on the Urgent count,
  // so an unnamed URL could move under the reader.
  function switchView(v: FindingView) {
    setParam("view", v);
  }

  // Search input: local state for keystroke responsiveness, debounced into the
  // URL (the real source of truth) so search survives a refresh or a share.
  const [qInput, setQInput] = useState(q);
  const committedQ = useRef(q);
  // Collapsed by default, same pattern as Decisions' action-class legend — the
  // must-fix tier badges carry a hover title, but that's easy to miss.
  const [showMustFixLegend, setShowMustFixLegend] = useState(false);
  useEffect(() => {
    // URL changed from outside the box (deep link, cluster title link, clear).
    if (q !== committedQ.current) {
      committedQ.current = q;
      setQInput(q);
    }
  }, [q]);
  useEffect(() => {
    if (qInput === committedQ.current) return;
    const t = setTimeout(() => {
      committedQ.current = qInput;
      setParam("q", qInput);
    }, 300);
    return () => clearTimeout(t);
  }, [qInput]);

  function clearAll() {
    committedQ.current = "";
    setQInput("");
    void navigate({ to: "/investigate/findings", search: { view } });
  }

  return (
    <div>
      <PageHeader
        title="Findings"
        subtitle="Risk-scored across cloud posture, images, and dependencies."
      />

      {/* View switcher */}
      <div role="tablist" aria-label="Finding views" className="-mx-3 mb-4 flex items-center gap-0.5 overflow-x-auto border-b border-border-subtle px-3 sm:-mx-5 sm:px-5">
        {FINDING_VIEWS.map((v) => (
          <button
            key={v.id}
            role="tab"
            aria-selected={view === v.id}
            onClick={() => switchView(v.id)}
            className={`border-b-2 px-3 py-2 text-xs transition-colors ${
              view === v.id
                ? "border-teal text-text"
                : "border-transparent text-text-3 hover:text-text-2"
            }`}
          >
            {v.label}{tabCount(counts[v.id])}
          </button>
        ))}
        <div className="ml-auto flex items-center">
          <Link
            to="/settings"
            search={{ sub: "suppressions" }}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs text-text-3 transition-colors hover:text-text"
            title="View suppressed findings"
          >
            <EyeOff className="h-3.5 w-3.5" />
            <span>Suppressed</span>
          </Link>
        </div>
      </div>

      {/* Filters — shown on every view so they're discoverable. The band pills and
          the grouping/sort controls only apply to All; Urgent and Quick wins
          pre-filter by their own definition, so those controls are hidden there. */}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        {/* Band filter */}
        {view === "all" && (
          <>
            <div className="flex gap-0.5">
              {BANDS.map((b) => (
                <button
                  key={b.value || "all"}
                  title={b.title}
                  onClick={() => setParam("band", b.value)}
                  className={`rounded px-2.5 py-1 text-[11px] transition-colors ${
                    band === b.value
                      ? "bg-surface-3 text-text"
                      : `text-text-3 hover:text-text-2 ${b.color ?? ""}`
                  }`}
                >
                  {b.label}
                </button>
              ))}
            </div>
            <div className="h-3 w-px bg-border-subtle" />
          </>
        )}

        {/* Source filter — teal highlight when active so filter state is visible at a glance */}
        <select
          value={source}
          onChange={(e) => setParam("source", e.target.value)}
          aria-label="Source filter"
          className={`rounded border px-2 py-1 text-[11px] outline-none focus:border-teal transition-colors ${
            source ? "border-teal/60 bg-teal/5 text-teal" : "border-border-subtle bg-bg text-text-2"
          }`}
        >
          {SOURCES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>

        {/* Provider filter — teal highlight when active */}
        <select
          value={provider}
          onChange={(e) => setParam("provider", e.target.value)}
          aria-label="Provider filter"
          className={`rounded border px-2 py-1 text-[11px] outline-none focus:border-teal transition-colors ${
            provider ? "border-teal/60 bg-teal/5 text-teal" : "border-border-subtle bg-bg text-text-2"
          }`}
        >
          {PROVIDERS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </select>

        {/* Category / type filter — lets users filter out dominant types (e.g. privesc) */}
        <select
          value={category}
          onChange={(e) => setParam("category", e.target.value)}
          aria-label="Type filter"
          className={`rounded border px-2 py-1 text-[11px] outline-none focus:border-teal transition-colors ${
            category ? "border-teal/60 bg-teal/5 text-teal" : "border-border-subtle bg-bg text-text-2"
          }`}
        >
          {CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
        </select>

        <OwnerEnvFilters owner={owner} environment={environment} onChange={setParam} />

        <div className="relative min-w-[12rem] flex-1 max-w-xs max-sm:max-w-none">
          <input
            value={qInput}
            onChange={(e) => setQInput(e.target.value)}
            placeholder="search findings…"
            className="w-full rounded border border-border-subtle bg-bg px-2.5 py-1 pr-7 text-[11px] text-text outline-none focus:border-teal"
          />
          {qInput && (
            <button onClick={() => { committedQ.current = ""; setQInput(""); setParam("q", ""); }} className="absolute right-2 top-1/2 -translate-y-1/2 text-text-3 hover:text-text-2">✕</button>
          )}
        </div>

        <div className="ml-auto flex items-center gap-2">
          {/* Clear all — visible when any non-default filter is active */}
          {checks.length > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-teal/60 bg-teal/5 px-2 py-0.5 text-[11px] text-teal">
              {checks.length === 1 ? checks[0] : `${checks.length} checks`}
              {/* live evidence narrows one check: without the check it is a 400, so it goes too. */}
              <button onClick={() => setParams({ checks: "", live: "" })} aria-label="Clear the check filter" className="hover:text-red">✕</button>
            </span>
          )}
          {live && (
            <span className="inline-flex items-center gap-1 rounded border border-teal/60 bg-teal/5 px-2 py-0.5 text-[11px] text-teal" title="No IaC declaration and no verified-gone resource: the evidence a compliance control counts">
              live evidence only
              <button onClick={() => setParam("live", "")} aria-label="Clear the live evidence filter" className="hover:text-red">✕</button>
            </span>
          )}
          {cluster && (
            <span className="inline-flex items-center gap-1 rounded border border-teal/60 bg-teal/5 px-2 py-0.5 text-[11px] text-teal" title={`${cluster}: read again from the queue, so it may differ from the card when decisions changed since`}>
              queue cluster
              <button onClick={() => setParam("cluster", "")} aria-label="Clear the queue cluster" className="hover:text-red">✕</button>
            </span>
          )}
          {ids.length > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-teal/60 bg-teal/5 px-2 py-0.5 text-[11px] text-teal">
              {ids.length === 1 ? "1 finding" : `${ids.length} findings`}
              <button onClick={() => setParam("ids", "")} aria-label="Clear the finding set" className="hover:text-red">✕</button>
            </span>
          )}
          {mustFixClass && (
            <span className="inline-flex items-center gap-1 rounded border border-teal/60 bg-teal/5 px-2 py-0.5 text-[11px] text-teal">
              class: {mustFixClass}
              <button onClick={() => setParam("class", "")} aria-label="Clear the class filter" className="hover:text-red">✕</button>
            </span>
          )}
          {(band || source || provider || category || owner || environment || mustFixClass || qInput || exactSet) && (
            <button
              onClick={clearAll}
              className="text-[11px] text-text-3 hover:text-red transition-colors"
              title="Clear all filters"
            >
              ✕ clear
            </button>
          )}
          {view === "all" && (
            <>
              {/* Sort — the flat view can sort by detection date. Grouped stays
                  score-ordered. */}
              {(!grouped || routed) && (
                <select
                  value={sort}
                  onChange={(e) => setParam("sort", e.target.value === "score" ? "" : e.target.value)}
                  aria-label="Sort"
                  className="rounded border border-border-subtle bg-bg px-2 py-1 text-[11px] text-text-2 outline-none focus:border-teal"
                >
                  {SORTS.map((s) => <option key={s.value} value={s.value}>Sort: {s.label}</option>)}
                </select>
              )}
              {routed ? (
                <span className="text-[11px] text-text-3" title="Grouped checks carry no owner, environment or urgency class">
                  owner, environment and class filters list instances
                </span>
              ) : (
                <>
                  <ToggleBtn label="Grouped" active={grouped} onClick={() => setParam("grouped", "")} />
                  <ToggleBtn label="All instances" active={!grouped} onClick={() => setParam("grouped", false)} />
                </>
              )}
            </>
          )}
          <button
            onClick={() => setShowMustFixLegend((v) => !v)}
            className="text-[11px] text-text-3 underline decoration-dotted hover:text-teal"
          >
            {showMustFixLegend ? "hide" : "what do the urgency tiers mean?"}
          </button>
        </div>
      </div>

      {showMustFixLegend && (
        <div className="mb-4">
          <MustFixLegend />
        </div>
      )}

      {allOnly && (
        <div role="note" className="mb-3 text-[11px] text-amber">
          {isFilterBand(band) && exactSet
            ? "The score band and exact-set filters apply"
            : isFilterBand(band) ? "The score band filter applies" : "The exact-set filter applies"}{" "}
          on All only; this list is not narrowed by {isFilterBand(band) && exactSet ? "them" : "it"}.{" "}
          <button onClick={() => switchView("all")} className="text-teal hover:underline">Open All</button>
        </div>
      )}
      {/* The monitor band narrows the grouped view only: the instance list has
          no score ceiling, so it says so rather than reading as narrowed. */}
      {band === "monitor" && (view !== "all" || !grouped || routed) && (
        <div role="note" className="mb-3 text-[11px] text-amber">
          The monitor band filter applies to the grouped All view only; this list is not narrowed by it.
        </div>
      )}

      {/* Main content — gated per view */}
      {view === "urgent" && <MustFixView filter={shared} />}
      {view === "quickWins" && <StartHereView filter={shared} />}
      {view === "all" && (
        grouped && !routed
          // Keyed on the band: whether the monitor band shows is set from the
          // band on mount, so switching band in place starts it afresh.
          ? <ClusterView key={band} band={band} source={source} provider={provider} category={category} search={q} checks={checks}
              monitorTotal={summary.data?.by_band ? summary.data.by_band.monitor ?? 0 : undefined} />
          : <InstanceView band={band} source={source} provider={provider} category={category} owner={owner} environment={environment} mustFixClass={mustFixClass} search={q} checks={checks} ids={ids} cluster={cluster} live={live} sort={sort} />
      )}
    </div>
  );
}

// ── Grouped (clustered) view ──────────────────────────────────────────────────

// issueCount is how many issues the cluster line names. A truncated read holds
// only the top checks, so its own count is a floor; the server's total_checks
// is the exact count only when the page shows every cluster the server matched
// (no band filter or monitor fold applied in the browser) and the total came back.
function issueCount(shown: number, data: { truncated?: boolean; total_checks?: number } | undefined, showsServerSet: boolean): { count: number; atLeast: boolean } {
  if (!data?.truncated) return { count: shown, atLeast: false };
  if (showsServerSet && typeof data.total_checks === "number" && data.total_checks >= shown) {
    return { count: data.total_checks, atLeast: false };
  }
  return { count: shown, atLeast: true };
}

// monitorTotal is the summary's monitor-band count, the number Home's tile
// shows; undefined while it is unknown.
function ClusterView({ band, source, provider, category, search, checks = [], monitorTotal }: { band: string; source: string; provider: string; category: string; search: string; checks?: string[]; monitorTotal?: number }) {
  const isAdmin = useIsAdmin();
  // A link that names its checks shows every one of them, monitor band
  // included: hiding one would leave the count it came from unmatched.
  // band=monitor (Home's below-threshold tile) asks for the monitor band
  // itself: it lists only those checks, shown rather than folded away.
  const monitorOnly = band === "monitor";
  const [showExpected, setShowExpected] = useState(checks.length > 0 || monitorOnly);
  // Source, provider, type, search, the check set and the monitor band narrow
  // on the server, before the 500-cluster cap, so a match ranked below the top
  // 500 is found: the monitor band ranks last, so a filter after the cap would
  // keep none of it.
  const { data, isLoading, isError, isPlaceholderData } = useFindingClusters(
    { source, provider, category, q: search, checks, band: monitorOnly ? "monitor" : undefined }, { keepPrevious: true });
  // The previous filter's clusters stay up while the new filter loads: dimmed,
  // with no count, since those numbers answer the old filter.
  const stale = isPlaceholderData;
  const all = data?.items ?? [];
  const sq = search.trim();
  const serverFiltered = !!(source || provider || category || sq || checks.length > 0 || monitorOnly);
  // The summary counts the whole monitor band, the number Home's tile shows;
  // with another filter on, only the clusters read can say how many match.
  const monitorCount = monitorOnly && !(source || provider || category || sq || checks.length > 0) ? monitorTotal : undefined;

  const filtered = all.filter((c) =>
    monitorOnly || !isFilterBand(band) || bandAtLeast(c.worst_band, band));
  // A band filter ranks an unscored cluster (no band yet, still enriching)
  // below every band, so it vanishes with no sign it exists.
  const unscoredHidden = isFilterBand(band) ? all.filter((c) => !c.worst_band).length : 0;

  const expectedCount = filtered.filter((c) => c.worst_band === "monitor").length;
  const clusters = showExpected ? filtered : filtered.filter((c) => c.worst_band !== "monitor");
  const issues = issueCount(clusters.length, data, showExpected && (monitorOnly || !isFilterBand(band)));

  return (
    <>
      {stale && (
        <div role="status" className="mb-3 text-[11px] text-text-3">Updating…</div>
      )}
      {/* Actionable count + monitor-band toggle */}
      {!isLoading && !isError && !stale && (
        <div className="mb-3 flex items-center justify-between text-[11px]">
          <span className="text-text-2">
            {monitorCount !== undefined && (
              <span>
                <span className="font-medium text-text">{monitorCount.toLocaleString()}</span> lower-risk{" "}
                {monitorCount === 1 ? "finding" : "findings"} (monitor) across{" "}
              </span>
            )}
            {issues.atLeast && "at least "}
            <span className="font-medium text-text">{issues.count.toLocaleString()}</span>{" "}
            {monitorOnly && monitorCount === undefined && "lower-risk "}
            {issues.count === 1 ? "issue" : "issues"}
            {monitorOnly && monitorCount === undefined && " (monitor)"}
            {sq ? (
              <>
                {" "}matching{" "}
                <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-text-2">"{search}"</span>
              </>
            ) : (
              !monitorOnly && (issues.count === 1 ? " needs attention" : " need attention")
            )}
            {checks.length > 0 && (
              <span className="text-text-3">
                {" "}· {clusters.reduce((n, c) => n + c.resources, 0).toLocaleString()} affected resources
              </span>
            )}
            {data?.truncated && (
              <span className="text-text-3">
                {" "}· showing the top {all.length.toLocaleString()}
                {issues.atLeast && typeof data.total_checks === "number" &&
                  ` of ${data.total_checks.toLocaleString()} ${serverFiltered ? "matching " : ""}checks`} by score
              </span>
            )}
          </span>
          {expectedCount > 0 && (
            <button onClick={() => setShowExpected((v) => !v)} className="text-text-3 hover:text-teal">
              {showExpected ? "▾ hide" : "▸ show"} {expectedCount} scored under {SCORE_THRESHOLDS.pipeline}
            </button>
          )}
        </div>
      )}
      {!isLoading && !isError && !stale && unscoredHidden > 0 && (
        <div role="status" className="mb-3 text-[11px] text-amber">
          {unscoredHidden} unscored {unscoredHidden === 1 ? "issue" : "issues"} hidden by this filter — scoring is still running.
        </div>
      )}
      {isLoading && <Loading />}
      {isError && (
        <ErrorNote message="Could not load findings — the service may be temporarily busy. Refresh to retry." />
      )}
      {!isLoading && !isError && !stale && all.length === 0 && (
        <Empty message={serverFiltered ? "No open findings match these filters." : "No findings. Connect a source and run a sync."} />
      )}
      {!isLoading && !isError && !stale && clusters.length === 0 && all.length > 0 && (
        <div className="rounded-lg border border-border-subtle bg-surface p-4 text-[11px] text-text-2">
          {/* Use filtered count not total — "All 500" is misleading when search narrows to 89.
              The count is of clusters, so it names issues, not findings. */}
          {serverFiltered || band ? (
            <>
              <span className="font-medium text-text">{filtered.length.toLocaleString()}</span> matching issue{filtered.length !== 1 ? "s" : ""} {filtered.length === 0 ? "found." : `scored under ${SCORE_THRESHOLDS.pipeline} (monitor band), below the pipeline threshold.`}{" "}
              {filtered.length > 0 && (
                <button onClick={() => setShowExpected(true)} className="text-teal hover:underline">Show them.</button>
              )}
              {filtered.length === 0 && sq && (
                <span className="ml-1 text-text-3">These findings may have score=0 (enrichment pending after recent sync) — check back in a few minutes.</span>
              )}
            </>
          ) : (
            <>
              All {(filtered.length > 0 ? filtered.length : all.length).toLocaleString()} issue{(filtered.length > 0 ? filtered.length : all.length) !== 1 ? "s" : ""} scored under {SCORE_THRESHOLDS.pipeline} (monitor band), below the pipeline threshold.{" "}
              <button onClick={() => setShowExpected(true)} className="text-teal hover:underline">Show them.</button>
            </>
          )}
        </div>
      )}
      <div aria-busy={stale || undefined} className={`space-y-2 transition-opacity ${stale ? "opacity-50" : ""}`}>
        {clusters.map((c) => (
          <ClusterCard key={`${c.source}:${c.check_id}:${c.granted_by ?? ""}`} cluster={c} isAdmin={isAdmin} />
        ))}
      </div>
    </>
  );
}

// ClusterCard shows a finding cluster for exploration — score, fix, agent recommendation.
// Governance actions (approve/deny) live in Decisions only.
function ClusterCard({ cluster: c, isAdmin }: { cluster: FindingCluster; isAdmin: boolean }) {
  const [open, setOpen] = useState(false);
  const fix = clusterFixText(c);
  const isEnriching = !c.max_score_known;

  const bandAccent = c.worst_band === 'page' ? '#ef4444' : c.worst_band === 'high' ? '#f97316' : c.worst_band === 'pipeline' ? '#f59e0b' : 'var(--graph-border)';

  return (
    <div className="glass rounded-xl overflow-hidden activity-shimmer-hover"
         style={{borderLeft: `3px solid ${bandAccent}`}}>
      {/* div+role instead of <button> — <Link> (→<a>) inside <button> is invalid HTML
          and causes browser-specific expand/collapse inconsistencies. */}
      <div
        className="card-hover flex w-full items-start gap-3 rounded-lg p-3 text-left cursor-pointer select-none"
        onClick={() => setOpen((v) => !v)}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen((v) => !v); } }}
      >
        {/* Score badge with band label below */}
        <div className="flex flex-col items-center gap-0.5 shrink-0">
          {isEnriching ? (
            <div className="flex h-9 w-9 items-center justify-center rounded border border-border-subtle bg-surface-2">
              <span className="text-[11px] text-text-3">unknown</span>
            </div>
          ) : (
            <ScoreBadge score={c.max_score} band={c.worst_band} />
          )}
        </div>

        <div className="min-w-0 flex-1">
          {/* Top row: chevron + resource count + title + badges */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 text-text-3 text-[11px] shrink-0">
              {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
              <span className="rounded bg-teal/10 px-1.5 py-0.5 text-[11px] font-medium text-teal tabular-nums">
                {c.resources}
              </span>
            </span>
            {/* Title deep-links to filtered view — stopPropagation so the
                parent div toggle doesn't also fire and filter out all other clusters. */}
            <Link
              to="/investigate/findings"
              search={{ q: c.check_id } as Record<string, string>}
              onClick={(e) => e.stopPropagation()}
              className="font-medium text-text hover:text-teal transition-colors"
              title={`Filter to ${c.check_id}`}
            >
              {c.title}
            </Link>
            {c.known_exploited && <KevBadge />}
            {/* Source label */}
            {c.source && (
              <span className="rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-text-3">{sourceLabel(c.source)}</span>
            )}
            {/* check_id: CVE links to NVD, others show copy-on-right-click */}
            {isCVE(c.check_id) ? (
              <a
                href={`https://nvd.nist.gov/vuln/detail/${c.check_id}`}
                target="_blank"
                rel="noopener noreferrer"
                onClick={e => e.stopPropagation()}
                className="font-mono text-[11px] text-teal hover:underline"
                title="View on NVD"
              >
                {c.check_id}
              </a>
            ) : (
              <Link
                to="/investigate/findings"
                search={{ q: c.check_id } as Record<string, string>}
                onClick={(e) => e.stopPropagation()}
                className="font-mono text-[11px] text-text-3 hover:text-teal transition-colors"
              >
                {c.check_id}
              </Link>
            )}
          </div>

          {c.granted_by && (
            <p className="mt-0.5 text-[11px] text-text-3" title="Every instance of this row is granted by the same policy statement: fix it once">
              granted by {c.granted_by}
            </p>
          )}
          {c.escalation_proven != null && (
            <p className="mt-0.5 text-[11px] text-text-3">
              {c.escalation_proven.toLocaleString()} proven escalation{c.escalation_proven === 1 ? "" : "s"}
              {" · "}{(c.escalation_unknown ?? 0).toLocaleString()} unproven (the target's privilege or trust was not read)
            </p>
          )}

          {/* Score drivers — explain why the score is high without expanding */}
          {!isEnriching && c.known_exploited && (
            <p className="mt-0.5 text-[11px] text-text-3">
              known exploited vulnerability (CISA KEV)
            </p>
          )}

          {/* Remediation hint — visible without expanding */}
          {fix && (
            <p className="mt-0.5 max-w-prose truncate text-[11px] text-text-3" title={fix}>
              <span className="text-teal">Fix: </span>{fix}
            </p>
          )}

        </div>
      </div>

      {open && (
        <div className="border-t border-border-subtle/50 px-3 py-3">
          {fix && (
            <p className="mb-3 rounded border border-teal/20 bg-teal/5 px-2.5 py-2 text-[11px] leading-relaxed text-text-2">
              <span className="font-medium text-teal">Fix: </span>{fix}
            </p>
          )}
          <div className="mb-3">
            <button
              onClick={(e) => {
                e.stopPropagation();
                const facts = [`check: ${c.check_id}`, `${c.resources} affected resource${c.resources !== 1 ? "s" : ""}`];
                if (c.max_score_known) facts.push(`score: ${c.max_score}`);
                if (c.known_exploited) facts.push("CISA KEV — known exploited");
                if (c.remediation) facts.push(`suggested fix: ${c.remediation}`);
                else if (c.remediation_differs) facts.push("the instances carry different fixes");
                openAssistant({
                  subject: `Investigate finding: ${c.title}`,
                  facts,
                  question: "What is the risk and how should I prioritise remediation?",
                });
              }}
              className="rounded-lg border border-teal/30 bg-teal/10 px-3 py-1.5 text-[11px] font-medium text-teal transition-colors hover:bg-teal/20"
            >
              Ask AI →
            </button>
          </div>
          <ClusterInstances checkID={c.check_id} source={c.source} isAdmin={isAdmin} />
        </div>
      )}
    </div>
  );
}

// PREVIEW_ROWS bounds how many instance rows of an expanded group fetch their
// context up front; the rest fetch when opened.
const PREVIEW_ROWS = 10;

// ClusterInstances lazily fetches the instances for one check when expanded,
// from the cluster's source: a cluster is one check from one source, so its
// instance list counts what its badge counts.
// Groups by resource type so it's immediately clear what categories of thing
// are affected (packages, EC2 instances, IAM roles, etc.) rather than just
// an opaque account number that only works for AWS ARNs.
function ClusterInstances({ checkID, source, isAdmin }: { checkID: string; source?: string; isAdmin: boolean }) {
  const { data, isLoading } = useFindings({ check_id: checkID, source, sort: "score" });
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const items = data?.pages.flatMap((p) => p.items) ?? [];
  if (isLoading) return <Loading />;
  if (items.length === 0) return <Empty message="No instances." />;

  // Group by type, falling back to source when type is absent.
  const groups = new Map<string, Finding[]>();
  for (const f of items) {
    const key = f.resource_type || f.source || "unknown";
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(f);
  }

  // Sort groups: higher-scored groups first.
  const sortedGroups = [...groups.entries()].sort(
    (a, b) => Math.max(...b[1].map((f) => f.score)) - Math.max(...a[1].map((f) => f.score)),
  );
  // Only the first PREVIEW_ROWS rows, in display order, prefetch a preview.
  const groupOffsets = sortedGroups.reduce<number[]>((acc, _g, i) => {
    acc.push(i === 0 ? 0 : acc[i - 1] + sortedGroups[i - 1][1].length);
    return acc;
  }, []);

  return (
    <div className="space-y-4">
      {sortedGroups.map(([type, fs], gi) => (
        <div key={type}>
          <div className="mb-1.5 flex items-center gap-2 text-[11px] uppercase tracking-wide text-text-3">
            <span className="text-text-2">{typeGroupLabel(type)}</span>
            <span>· {fs.length} affected</span>
            {accountOf(fs[0]?.resource_id) && (
              <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] normal-case text-text-3">
                {accountOf(fs[0].resource_id)}
              </span>
            )}
          </div>
          <table className="w-full border-collapse text-sm">
            <tbody>
              {fs.map((f, i) => (
                <FindingRow key={f.id} finding={f} isAdmin={isAdmin} compact
                  preview={groupOffsets[gi] + i < PREVIEW_ROWS} onOpenPanel={setSelectedFindingId} />
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <FindingDetailPanel findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} />
    </div>
  );
}

// typeGroupLabel makes resource_type values human-readable as section headers.
function typeGroupLabel(type: string): string {
  const map: Record<string, string> = {
    package: "Packages", ec2_instance: "EC2 Instances", iam_role: "IAM Roles",
    iam_user: "IAM Users", gcp_service_account: "Service Accounts",
    s3_bucket: "S3 Buckets", gcs_bucket: "GCS Buckets", k8s_pod: "Pods",
    k8s_deployment: "Deployments", k8s_service: "Services",
    security_group: "Security Groups", github_repo: "Repos",
    gce_instance: "GCE Instances", subnet: "Subnets", dns_record: "DNS Records",
  };
  return map[type] ?? assetTypeLabel(type);
}

// accountOf pulls the AWS account id out of an ARN resource id, or null.
function accountOf(resourceID?: string): string | null {
  const m = resourceID?.match(/arn:aws:[^:]*:[^:]*:(\d{12}):/);
  return m ? m[1] : null;
}

// repoShort trims an org prefix so "example-org/infra" → "infra".
function repoShort(repo: string): string {
  const slash = repo.lastIndexOf("/");
  return slash >= 0 ? repo.slice(slash + 1) : repo;
}

// ── Flat (all instances) view ─────────────────────────────────────────────────

function InstanceView({ band, source, provider, category, owner, environment, mustFixClass, search, checks = [], ids = [], cluster = "", live = false, sort }: { band: string; source: string; provider: string; category: string; owner?: string; environment?: string; mustFixClass?: string; search: string; checks?: string[]; ids?: string[]; cluster?: string; live?: boolean; sort?: "score" | "detected" }) {
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkReason, setBulkReason] = useState("");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const isAdmin = useIsAdmin();
  const bulk = useBulkSuppress();
  const sentinelRef = useRef<HTMLDivElement>(null);

  // Every filter runs on the server, so each page is already narrowed and a
  // match beyond the first page is not missed.
  // source_groups lets binary siblings of one source package and CVE fold
  // into one row (foldSourceSiblings); the count below still counts findings.
  const filter: FindingFilter = { provider, category, q: search, checks, source_groups: true };
  if (source) filter.source = source;
  if (sort) filter.sort = sort;
  if (owner) filter.owner = owner;
  if (environment) filter.environment = environment;
  if (mustFixClass) filter.must_fix_class = mustFixClass;
  if (ids.length > 0) filter.ids = ids;
  if (cluster) filter.cluster = cluster;
  if (live) filter.live_only = true;
  // Band → minScore mapping. The band pills and search live in the parent
  // toolbar; this view must not carry its own, which would shadow the parent
  // search and apply a second, different score threshold.
  if (isFilterBand(band)) filter.min_score = SCORE_THRESHOLDS[band];
  const query = useFindings(filter);
  const { data, isLoading, isError, error, hasNextPage, isFetchingNextPage } = query;

  // Auto-load next page when the sentinel scrolls into view.
  useInfiniteSentinel(sentinelRef, query);

  const items = data?.pages.flatMap((p) => p.items) ?? [];
  const rows = foldSourceSiblings(items);
  const keyboard = useKeyboardListNav(rows.map((row) => row.head.id), setSelectedFindingId, !selectedFindingId);
  const groupsUnread = data?.pages.some((p) => p.source_groups_known === false) ?? false;
  const clusterPartial = data?.pages.some((p) => p.cluster_complete === false) ?? false;

  // Multi-select bulk suppress (admin) — the team-triage path. Selection is
  // scoped to the rows currently loaded; select-all covers the fetched page.
  const selectable = isAdmin;
  const selectableItems = items.filter((f) => !f.is_suppressed);
  const allSelected = selectableItems.length > 0 && selectableItems.every((f) => selected.has(f.id));
  // A folded row selects every finding it stands for.
  function toggle(ids: string[]) {
    setSelected((prev) => {
      const next = new Set(prev);
      const on = !ids.every((id) => prev.has(id));
      for (const id of ids) on ? next.add(id) : next.delete(id);
      return next;
    });
  }
  function toggleAll() {
    setSelected(allSelected ? new Set() : new Set(selectableItems.map((f) => f.id)));
  }
  // mutate (not mutateAsync): a failed bulk call surfaces via bulk.error in
  // the bar instead of an unhandled promise rejection, and keeps the selection.
  function bulkSuppress(expiresAt: string) {
    const reason = bulkReason.trim();
    if (!reason || selected.size === 0 || bulk.isPending) return;
    bulk.mutate(
      { ids: [...selected], reason, expiresAt },
      { onSuccess: () => { setSelected(new Set()); setBulkReason(""); } },
    );
  }

  return (
    <>
      {/* Bulk action bar — appears when rows are selected (admin) */}
      {selectable && selected.size > 0 && (
        <BulkSuppressBar
          accent="amber"
          count={selected.size}
          reason={bulkReason}
          onReasonChange={setBulkReason}
          onSuppress={bulkSuppress}
          onClear={() => setSelected(new Set())}
          isPending={bulk.isPending}
          errorMessage={bulk.isError ? (bulk.error as Error).message : undefined}
        />
      )}

      {isLoading && <Loading />}
      {isError && <ErrorNote message={(error as Error).message} />}
      {!isLoading && items.length === 0 && <Empty message="No findings match these filters." />}
      {items.length > 0 && (
        <>
          <p className="mb-2 hidden text-[11px] text-text-3 md:block">j/k to move · Enter to open</p>
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-border-subtle text-left text-[11px] uppercase text-text-3">
                {selectable && (
                  <th className="w-6 py-2">
                    <input type="checkbox" checked={allSelected} onChange={toggleAll} aria-label="select all findings" />
                  </th>
                )}
                <th className="py-2 pr-3 font-medium">Score</th>
                <th className="py-2 font-medium">Title</th>
                <th className="vg-col-optional py-2 font-medium">Severity</th>
                <th className="vg-col-optional py-2 font-medium">Resource</th>
                <th className="vg-col-optional py-2 font-medium">Source</th>
                {isAdmin && <th className="py-2 font-medium">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const ids = [row.head.id, ...row.siblings.map((s) => s.id)];
                return (
                  <FindingRow
                    key={row.head.id}
                    finding={row.head}
                    siblingNote={siblingNote(row)}
                    isAdmin={isAdmin}
                    selectable={selectable}
                    selected={ids.every((id) => selected.has(id))}
                    onToggleSelect={() => toggle(ids)}
                    onOpenPanel={setSelectedFindingId}
                    active={keyboard.activeId === row.head.id}
                    rowRef={keyboard.activeId === row.head.id ? keyboard.rowRef : undefined}
                  />
                );
              })}
            </tbody>
          </table>
          {/* Sentinel — auto-triggers next page fetch when scrolled into view */}
          <div ref={sentinelRef} className="h-px" />
          {isFetchingNextPage && (
            <div className="mt-3 text-center text-[11px] text-text-3">Loading…</div>
          )}
          {groupsUnread && (
            <div role="note" className="mt-3 text-center text-[11px] text-amber">
              Source packages could not be read, so binary packages of one source are listed separately.
            </div>
          )}
          {!hasNextPage && items.length > 0 && (
            <div className="mt-3 text-center text-[11px] text-text-3">
              {rows.length < items.length
                ? `${items.length} findings in ${rows.length} rows (binary packages of one source package and CVE share a row)`
                : `${items.length} issues total`}
            </div>
          )}
          <div className="mt-2 text-right">
            <ExportFindingsButton items={items} partial={!!hasNextPage} />
          </div>
        </>
      )}
      {/* Shown with or without rows: an empty partial read is not "no findings". */}
      {clusterPartial && (
        <div role="note" className="mt-3 text-center text-[11px] text-amber">
          The review queue read only part of the pending decisions, so this cluster may hold more findings than these.
        </div>
      )}

      <FindingDetailPanel findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} />
    </>
  );
}

function ToggleBtn({ label, active, onClick }: { label: string; active: boolean; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      className={`rounded px-2.5 py-1 text-[11px] ${active ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}
    >
      {label}
    </button>
  );
}

function FindingRow({ finding: f, siblingNote = "", isAdmin, compact, preview, selectable, selected, onToggleSelect, onOpenPanel, active = false, rowRef }: { finding: Finding; siblingNote?: string; isAdmin: boolean; compact?: boolean; preview?: boolean; selectable?: boolean; selected?: boolean; onToggleSelect?: () => void; onOpenPanel?: (id: string) => void; active?: boolean; rowRef?: React.Ref<HTMLTableRowElement> }) {
  const suppress = useSuppressFinding();
  const unsuppress = useUnsuppressFinding();
  const [open, setOpen] = useState(false);
  const [suppressOpen, setSuppressOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState(() => expiryBounds().initial);
  // +1 column when the selection checkbox is shown.
  const colSpan = (isAdmin ? (compact ? 5 : 6) : (compact ? 4 : 5)) + (selectable ? 1 : 0);

  // The API states this outright. It must not be guessed from score === 0 &&
  // !score_band, which is indistinguishable from a genuinely zero-scored finding
  // — real, fully-enriched low-risk findings would render as "still working on
  // it" forever, and a pipeline that had never run would look like one that had.
  const isEnriching = f.enrichment_state === "never_enriched";

  // A compact row marked preview fetches its context up front so the
  // mini-preview fills without a click; every other row fetches only when
  // expanded. Expanding a group used to fetch every instance at once.
  const detail = useFinding((compact && preview) || open ? f.id : "");

  const ctx = detail.data;

  return (
    <>
      <tr
        ref={rowRef}
        // Primary click opens the slide-over — the house convention for a
        // single-entity row. The chevron in the title cell still toggles the
        // inline detail, which the suppress form and the mini-preview hang off.
        onClick={() => (onOpenPanel ? onOpenPanel(f.id) : setOpen(v => !v))}
        className={`group border-b border-border-subtle/50 hover:bg-surface cursor-pointer ${f.is_suppressed ? "opacity-50" : ""} ${open ? "bg-surface" : ""} ${active ? "ring-1 ring-teal/40 bg-surface-2" : ""}`}
      >
        {/* Selection checkbox — suppressed rows aren't selectable */}
        {selectable && (
          <td className="py-2 pr-1 align-top" onClick={(e) => e.stopPropagation()}>
            <input
              type="checkbox"
              checked={!!selected}
              disabled={f.is_suppressed}
              onChange={onToggleSelect}
              aria-label={`select ${f.title}`}
            />
          </td>
        )}
        {/* Score column with band label */}
        <td className="py-2 pr-3 align-top">
          <div className="flex flex-col items-start gap-0.5">
            {isEnriching ? (
              <div className="flex h-8 w-8 items-center justify-center rounded border border-border-subtle bg-surface-2">
                <span className="animate-pulse text-[11px] text-text-3">···</span>
              </div>
            ) : (
              <ScoreBadge score={f.score} band={f.score_band} />
            )}
          </div>
        </td>

        {/* Title column */}
        <td className="py-2 pr-3">
          <div className="flex items-center gap-1.5 text-text group-hover:text-teal transition-colors flex-wrap">
            <button
              type="button"
              aria-expanded={open}
              aria-label={open ? `collapse details for ${f.title}` : `expand details for ${f.title}`}
              onClick={(e) => { e.stopPropagation(); setOpen(v => !v); }}
              className="shrink-0 text-text-3 hover:text-teal"
            >
              {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
            </button>
            <span className="font-medium">{compact ? shortenId(f.resource_id) || f.title : f.title}</span>
            {f.known_exploited && <KevBadge />}
            {f.is_suppressed && (
              <span className="rounded border border-border-subtle bg-surface px-1 py-0.5 text-[11px] font-medium uppercase text-text-3">suppressed</span>
            )}
            {f.exception_expired && <ExceptionExpiredBadge />}
            <OwnerBadge finding={f} />
            <EnvironmentBadge env={f.environment} />
            {/* Evidence-backed urgency (the must-fix tier). */}
            <MustFixBadge cls={f.must_fix_class} state={f.enrichment_state} access={f.public_access} />
            <StalenessNote state={f.enrichment_state} />
            {/* check_id in flat view — helps identify the specific rule without expanding */}
            {!compact && f.check_id && (
              isCVE(f.check_id) ? (
                <a
                  href={`https://nvd.nist.gov/vuln/detail/${f.check_id}`}
                  target="_blank" rel="noopener noreferrer"
                  onClick={e => e.stopPropagation()}
                  className="font-mono text-[11px] text-teal hover:underline"
                >{f.check_id}</a>
              ) : (
                <span className="font-mono text-[11px] text-text-3">{f.check_id}</span>
              )
            )}
          </div>
          {siblingNote && <div className="mt-0.5 text-[11px] text-text-3">{siblingNote}</div>}
          {/* Compact mode: mini-preview (provenance, blast radius, remediation) */}
          {compact && (
            <div className="mt-0.5 space-y-0.5">
              {/* Mini-preview: provenance, blast radius, remediation hint */}
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px]">
                {ctx?.provenance?.source_repo && (
                  <span className="text-text-3">from{" "}
                    {ctx.provenance.source_repo.includes('/') ? (
                      <a
                        href={`https://github.com/${ctx.provenance.source_repo.replace(/^github\.com\//, '')}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        onClick={e => e.stopPropagation()}
                        className="text-teal hover:underline"
                      >
                        {repoShort(ctx.provenance.source_repo)}
                      </a>
                    ) : (
                      <span className="text-text-2">{repoShort(ctx.provenance.source_repo)}</span>
                    )}
                  </span>
                )}
                {(ctx?.blast?.count ?? 0) > 0 && (
                  ctx?.resource_id && !ctx.resource_id.startsWith("pkg:") ? (
                    <Link
                      to="/investigate/assets/$id"
                      params={{ id: ctx.resource_id }}
                      hash="blast-radius"
                      onClick={e => e.stopPropagation()}
                      className="text-teal hover:underline"
                    >
                      {ctx.blast!.count} reachable →
                    </Link>
                  ) : (
                    <span className="text-text-3">{ctx!.blast!.count} {ctx?.resource_id?.startsWith("pkg:") ? (ctx!.blast!.count === 1 ? "service" : "services") : "reachable"}</span>
                  )
                )}
                {ctx?.reasoning?.confidence_band === "low" && (
                  <span className="rounded bg-amber/10 px-1.5 py-0.5 text-[11px] font-medium text-amber">low confidence</span>
                )}
                {ctx?.remediation && !ctx?.provenance?.source_repo && (
                  <span className="max-w-xs truncate text-text-3 italic" title={ctx.remediation}>
                    {ctx.remediation.length > 55 ? ctx.remediation.slice(0, 55) + "…" : ctx.remediation}
                  </span>
                )}
                {!ctx && detail.isLoading && (
                  <span className="text-text-3 animate-pulse">···</span>
                )}
              </div>
            </div>
          )}
          {/* Flat (non-compact) mode: mini-preview when expanded */}
          {!compact && open && (
            <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px]">
              {ctx?.reasoning?.confidence_band === "low" && (
                <span className="rounded bg-amber/10 px-1.5 py-0.5 text-[11px] font-medium text-amber">low confidence</span>
              )}
            </div>
          )}
        </td>

        {/* Severity: always muted — score badge is the primary risk signal.
            Severity text is kept for reference but never colored. */}
        <td className="vg-col-optional py-2 pr-3">
          <span
            className="text-[11px] text-text-3 capitalize"
            title={`Detection severity: ${f.severity}`}
          >
            {f.severity}
          </span>
        </td>

        {/* Resource column: link to /assets/$id in flat view */}
        {!compact && (
          <td className="vg-col-optional py-2 pr-3">
            {f.resource_id ? (
              <Link
                to="/investigate/assets/$id"
                params={{ id: f.resource_id }}
                onClick={e => e.stopPropagation()}
                className="font-mono text-[11px] text-text-2 hover:text-teal transition-colors truncate max-w-[200px] block"
                title={f.resource_id}
              >
                {shortenId(f.resource_id)}
              </Link>
            ) : (
              <span className="font-mono text-[11px] text-text-2">—</span>
            )}
          </td>
        )}

        {/* Source / region column */}
        <td className="vg-col-optional py-2 text-[11px] text-text-3">
          {compact ? (
            <span>{f.region}</span>
          ) : (
            <span className="rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-text-3">{sourceLabel(f.source)}</span>
          )}
        </td>

        {/* Actions column */}
        {isAdmin && (
          <td className="py-2" onClick={e => e.stopPropagation()}>
            {f.is_suppressed ? (
              <Button onClick={() => unsuppress.mutate(f.id)} disabled={unsuppress.isPending}>Unsuppress</Button>
            ) : (
              // The suppress form lives in the inline detail row, so arming it
              // must also expand that row — otherwise the click looks inert.
              <Button onClick={() => { setSuppressOpen((v) => !v); setOpen(true); }}>Suppress</Button>
            )}
          </td>
        )}
      </tr>

      {/* Inline detail — no navigation required */}
      {open && (
        <tr className="border-b border-border-subtle/50 bg-surface/60">
          <td colSpan={colSpan} className="px-3 py-3">
            {/* Suppress form — inline when Suppress button is clicked */}
            {isAdmin && suppressOpen && !f.is_suppressed && (
              <form
                className="mb-3 flex items-end gap-2 rounded border border-amber/20 bg-amber/5 px-3 py-2.5"
                onClick={e => e.stopPropagation()}
                onSubmit={(e) => {
                  e.preventDefault();
                  suppress.mutate(
                    { id: f.id, reason, expiresAt: expiryToISO(expiry) },
                    { onSuccess: () => { setSuppressOpen(false); setReason(""); } },
                  );
                }}
              >
                <div className="flex-1">
                  <Field label="Reason for suppression" value={reason} onChange={(e) => setReason(e.target.value)}
                    placeholder="why this finding is being suppressed" required />
                </div>
                <ExpiryPicker value={expiry} onChange={setExpiry} />
                <Button variant="primary" type="submit" disabled={suppress.isPending || !reason || !expiry}>
                  {suppress.isPending ? "Suppressing…" : "Confirm"}
                </Button>
                <Button type="button" onClick={() => setSuppressOpen(false)}>Cancel</Button>
              </form>
            )}
            {suppress.isError && <p className="mb-2 text-[11px] text-red">{(suppress.error as Error).message}</p>}
            {detail.isLoading ? (
              <div className="text-[11px] text-text-3">Loading detail…</div>
            ) : ctx ? (
              <div className="space-y-2.5">
                {/* Remediation — most important, up top */}
                {ctx.remediation && (
                  <div className="rounded border border-teal/20 bg-teal/5 px-3 py-2 text-[11px]">
                    <span className="font-semibold text-teal">Fix: </span>
                    <span className="text-text-2">{ctx.remediation}</span>
                  </div>
                )}

                {/* Score factors — immediately after remediation so score justification is prominent */}
                {ctx.factors && ctx.factors.length > 0 && (
                  <div className="rounded border border-border-subtle/40 bg-surface-2/50 px-3 py-2">
                    <div className="mb-1.5 text-[11px] uppercase tracking-wide text-text-3">Why score {ctx.score}</div>
                    <div className="flex flex-wrap gap-x-4 gap-y-0.5">
                      {ctx.factors.map((fac, i) => (
                        <span key={i} className="text-[11px] text-text-3">
                          <span className="text-text-2">{factorLabel(fac.source)}</span>
                          {fac.detail && <span className="ml-1">{fac.detail}</span>}
                          {fac.points != null && <span className="ml-1 text-text tabular-nums">{fac.points >= 0 ? `+${fac.points}` : fac.points}</span>}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Exposure pills — promoted to be visible near the top */}
                <div className="flex flex-wrap items-center gap-1.5 empty:hidden">
                  <ExposureEvidence exposure={ctx.exposure} />
                </div>

                <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-[11px] md:grid-cols-4">
                  {/* Resource */}
                  {ctx.resource_id && (
                    <div>
                      <div className="text-[11px] uppercase tracking-wide text-text-3">Resource</div>
                      <div className="mt-0.5">
                        <Link
                          to="/investigate/assets/$id"
                          params={{ id: ctx.resource_id }}
                          onClick={e => e.stopPropagation()}
                          className="font-mono text-[11px] text-teal hover:underline break-all"
                        >
                          {ctx.resource_name || shortenId(ctx.resource_id)}
                        </Link>
                      </div>
                    </div>
                  )}

                  {/* Owner / account */}
                  {(ctx.provenance?.account_id || ctx.provenance?.owner) && (
                    <div>
                      <div className="text-[11px] uppercase tracking-wide text-text-3">Owner</div>
                      <div className="mt-0.5 text-text-2">
                        {ctx.provenance.owner && ctx.provenance.owner !== "unknown" && <span>{ctx.provenance.owner}</span>}
                        {ctx.provenance.account_id && (
                          <span className={`font-mono text-[11px] text-text-3 ${ctx.provenance.owner && ctx.provenance.owner !== "unknown" ? " block" : ""}`}>
                            {ctx.provenance.account_id}
                          </span>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Blast radius — what this asset can reach.
                      Package PURLs (pkg:…) represent supply-chain; show
                      "used by N services" rather than a navigable asset link. */}
                  {(ctx.blast?.count ?? 0) > 0 && (
                    <div>
                      <div className="text-[11px] uppercase tracking-wide text-text-3">
                        {ctx.resource_id?.startsWith("pkg:") ? "Used by" : "Blast radius"}
                      </div>
                      <div className="mt-0.5">
                        {ctx.resource_id && !ctx.resource_id.startsWith("pkg:") ? (
                          /* Navigate to asset detail; #blast-radius scrolls to the graph */
                          <Link to="/investigate/assets/$id" params={{ id: ctx.resource_id }}
                            hash="blast-radius"
                            onClick={e => e.stopPropagation()}
                            className="text-[11px] text-teal hover:underline">
                            {ctx.blast!.count} reachable — view connections →
                          </Link>
                        ) : (
                          <span className="text-[11px] text-text-2">
                            {ctx.blast!.count} {ctx.resource_id?.startsWith("pkg:") ? "service" : "asset"}{ctx.blast!.count !== 1 ? "s" : ""}
                          </span>
                        )}
                        {ctx.blast?.by_type && Object.entries(ctx.blast.by_type).length > 0 && (
                          <div className="mt-0.5 flex flex-wrap gap-x-2 text-[11px] text-text-3">
                            {Object.entries(ctx.blast.by_type).map(([t, n]) => (
                              <span key={t}>{typeGroupLabel(t)}: {n}</span>
                            ))}
                          </div>
                        )}
                        {ctx.blast && canAssumeText(ctx.blast, "IAM role") && (
                          <div className="mt-0.5 text-[11px] text-amber">{canAssumeText(ctx.blast, "IAM role")}</div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Source repo */}
                  {ctx.provenance?.source_repo && (
                    <div>
                      <div className="text-[11px] uppercase tracking-wide text-text-3">Deployed from</div>
                      <div className="mt-0.5 truncate">
                        {ctx.provenance.source_repo.includes('/') ? (
                          <a
                            href={`https://github.com/${ctx.provenance.source_repo.replace(/^github\.com\//, '')}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            onClick={e => e.stopPropagation()}
                            className="flex items-center gap-1 font-mono text-[11px] text-teal hover:underline"
                          >
                            <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                            {ctx.provenance.source_repo.replace(/^github\.com\//, '')}
                          </a>
                        ) : (
                          <span className="font-mono text-[11px] text-text-2">{ctx.provenance.source_repo}</span>
                        )}
                      </div>
                    </div>
                  )}

                  {detectionRows(ctx, (d) => d.toLocaleDateString()).map((r) => (
                    <div key={r.label}>
                      <div className="text-[11px] uppercase tracking-wide text-text-3">{r.label}</div>
                      <div className="mt-0.5 text-text-3">{r.value}</div>
                    </div>
                  ))}
                </div>

                {/* AHC reasoning — why the agent escalated or deprioritised this */}
                {ctx.reasoning?.summary && (
                  <div className="rounded border border-border-subtle bg-surface-2 px-3 py-2 text-[11px]">
                    <div className="mb-1 flex items-center gap-1.5 text-[11px] uppercase tracking-wide text-text-3">
                      <span>Agent analysis</span>
                      {ctx.reasoning.confidence_band && (
                        <span className={`rounded px-1.5 py-0.5 font-medium ${
                          ctx.reasoning.confidence_band === "high" ? "bg-teal/10 text-teal" :
                          ctx.reasoning.confidence_band === "low" ? "bg-amber/10 text-amber" : "bg-surface-3 text-text-3"
                        }`}>{ctx.reasoning.confidence_band} confidence</span>
                      )}
                      {ctx.reasoning.outcome && (
                        <span className={`rounded px-1.5 py-0.5 font-medium ${
                          ctx.reasoning.outcome === "escalated" ? "bg-orange/10 text-orange" :
                          ctx.reasoning.outcome === "parked_for_approval" ? "bg-amber/10 text-amber" : "bg-surface-3 text-text-3"
                        }`}>{ctx.reasoning.outcome.replace(/_/g, " ")}</span>
                      )}
                    </div>
                    <p className="text-text-2 leading-relaxed">{ctx.reasoning.summary}</p>
                    {ctx.reasoning.rationale && ctx.reasoning.rationale !== ctx.reasoning.summary && (
                      <p className="mt-1 text-text-3">{ctx.reasoning.rationale}</p>
                    )}
                    {ctx.reasoning.cove_concerns && ctx.reasoning.cove_concerns.length > 0 && (
                      <ul className="mt-1.5 space-y-0.5">
                        {ctx.reasoning.cove_concerns.map((concern, i) => (
                          <li key={i} className="flex items-start gap-1.5 text-[11px] text-amber">
                            <span className="shrink-0 mt-0.5">⚠</span>{concern}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* Actions */}
                <div className="flex items-center gap-2 border-t border-border-subtle/40 pt-2">
                  <Link to="/investigate/findings/$id" params={{ id: f.id }}
                    onClick={e => e.stopPropagation()}
                    className="text-[11px] text-teal hover:underline">
                    Full detail →
                  </Link>
                  {ctx.resource_id && (
                    <Link to="/investigate/assets/$id" params={{ id: ctx.resource_id }}
                      onClick={e => e.stopPropagation()}
                      className="text-[11px] text-text-3 hover:text-teal">
                      View asset →
                    </Link>
                  )}
                </div>
              </div>
            ) : null}
          </td>
        </tr>
      )}
    </>
  );
}
