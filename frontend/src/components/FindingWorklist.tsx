import { useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import type { Finding } from "../lib/api";
import { PREVIEW_PREFETCH_ROWS, useBulkSuppress, useIsAdmin, usePrefetchFinding, type useFindings } from "../lib/queries";
import { useInfiniteSentinel } from "../lib/useInfiniteSentinel";
import { ErrorNote, KevBadge, Loading, ScoreBadge } from "./ui";
import { BulkSuppressBar, type BulkAccent } from "./BulkSuppressBar";
import { FindingDetailPanel } from "./FindingDetailPanel";
import { MustFixBadge } from "./MustFixBadge";
import { distinctResourceLabels, shortenId } from "../lib/format";

// FindingWorklist is the shared machinery behind the opinionated worklists
// (Urgent and Quick wins): selection state, infinite scroll, bulk
// suppression with a required reason, and the 5-column evidence table. The two
// views were ~85% identical line-for-line; everything that actually differed
// between them — the banner, the query, the "why" column, the empty state and
// the footer count — is a prop, so a fix to the machinery lands in both.
export type FindingsQuery = ReturnType<typeof useFindings>;

export interface FindingWorklistProps {
  // Coloured context banner above the list. Rendered unconditionally.
  banner: ReactNode;
  // The already-invoked useFindings result. The caller owns the filter so it can
  // also read the query state (e.g. for a probe-informed empty state).
  query: FindingsQuery;
  // Accent for the bulk-suppress toolbar.
  accent: BulkAccent;
  // Header text and per-row renderer for the evidence ("why") column.
  whyHeader: ReactNode;
  whyColumn: (f: Finding) => ReactNode;
  // Shown when the list is empty and neither loading nor errored. The caller
  // computes it, so a view with an extra probe (must-fix's "has enrichment run?")
  // can explain WHY the list is empty.
  emptyState: ReactNode;
  // Footer line once every page is loaded, e.g. "12 must-fix findings".
  footer: (count: number) => ReactNode;
}

export function FindingWorklist({
  banner, query, accent, whyHeader, whyColumn, emptyState, footer,
}: FindingWorklistProps) {
  const isAdmin = useIsAdmin();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [reason, setReason] = useState("");
  // Row click opens the finding in a slide-over so triage never leaves the
  // worklist; the explicit "Open ↗" link is the escape hatch to the full page.
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const sentinelRef = useRef<HTMLDivElement>(null);
  const bulk = useBulkSuppress();
  const prefetch = usePrefetchFinding();

  const { data, isLoading, isError, error, hasNextPage, isFetchingNextPage } = query;
  // The previous filter's rows, kept up while the new filter's first page
  // loads: dimmed and marked busy, and never paged further.
  const stale = query.isPlaceholderData;
  useInfiniteSentinel(sentinelRef, { ...query, hasNextPage: hasNextPage && !stale });

  const items = useMemo(
    () => (data?.pages.flatMap((p) => p.items) ?? []).filter((f) => !f.is_suppressed),
    [data],
  );
  // Rows of one check repeat their title, so the resource is what tells them
  // apart: it shows on every width, lengthened where short forms collide.
  const resourceLabels = useMemo(() => distinctResourceLabels(items.map((f) => f.resource_id)), [items]);
  const allSelected = items.length > 0 && items.every((f) => selected.has(f.id));

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  }
  function toggleAll() {
    setSelected(allSelected ? new Set() : new Set(items.map((f) => f.id)));
  }
  // mutate (not mutateAsync): a failed bulk call surfaces via bulk.error in
  // the bar instead of an unhandled promise rejection, and keeps the selection.
  function suppressSelected(expiresAt: string) {
    const r = reason.trim();
    if (!r || selected.size === 0 || bulk.isPending) return;
    bulk.mutate(
      { ids: [...selected], reason: r, expiresAt },
      { onSuccess: () => { setSelected(new Set()); setReason(""); } },
    );
  }

  return (
    <>
      {banner}

      {isLoading && <Loading />}
      {isError && <ErrorNote message={(error as Error).message} />}
      {stale && items.length === 0 && <Loading rows={3} />}
      {!isLoading && !isError && !stale && items.length === 0 && emptyState}

      {items.length > 0 && (
        <>
          {/* Sticky bulk-action toolbar — appears once a selection exists (admin only). */}
          {isAdmin && selected.size > 0 && (
            <BulkSuppressBar
              accent={accent}
              count={selected.size}
              reason={reason}
              onReasonChange={setReason}
              onSuppress={suppressSelected}
              onClear={() => setSelected(new Set())}
              isPending={bulk.isPending}
              errorMessage={bulk.isError ? (bulk.error as Error).message : undefined}
            />
          )}

          <table
            aria-busy={stale || undefined}
            data-stale={stale ? "true" : undefined}
            className={`w-full border-collapse text-sm transition-opacity ${stale ? "opacity-50" : ""}`}
          >
            <thead>
              <tr className="border-b border-border-subtle text-left text-[11px] uppercase text-text-3 max-md:flex">
                {isAdmin && (
                  <th className="w-8 py-2">
                    <input type="checkbox" checked={allSelected} onChange={toggleAll} aria-label="select all" />
                  </th>
                )}
                <th className="py-2 pr-3 font-medium">Score</th>
                <th className="py-2 font-medium">Issue</th>
                <th className="py-2 font-medium max-md:hidden">{whyHeader}</th>
                <th className="vg-col-optional py-2 font-medium">Resource</th>
              </tr>
            </thead>
            <tbody>
              {items.map((f, i) => (
                <tr
                  key={f.id}
                  onClick={() => setSelectedFindingId(f.id)}
                  // The first rows are what a reader opens; warming every row a
                  // pointer crosses would run a blast walk per row.
                  onMouseEnter={i < PREVIEW_PREFETCH_ROWS ? () => prefetch(f.id) : undefined}
                  className="group cursor-pointer border-b border-border-subtle/50 align-top hover:bg-surface-2/40 max-md:flex max-md:flex-wrap max-md:items-start"
                >
                  {isAdmin && (
                    <td className="py-2 max-md:w-8 max-md:shrink-0" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={selected.has(f.id)} onChange={() => toggle(f.id)} aria-label={`select ${f.title}`} />
                    </td>
                  )}
                  <td className="py-2 max-md:shrink-0 max-md:pr-2"><ScoreBadge score={f.score} band={f.score_band} /></td>
                  <td className="py-2 max-md:min-w-0 max-md:flex-1">
                    <span className="break-words text-text transition-colors group-hover:text-teal">{f.title}</span>
                    {f.resource_id && (
                      <div data-cell="resource-inline" className="break-all font-mono text-[11px] text-text-2 md:hidden">
                        {resourceLabels.get(f.resource_id)}
                      </div>
                    )}
                    <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-2 text-[11px] text-text-3">
                      {f.known_exploited && <KevBadge />}
                      <MustFixBadge cls={f.must_fix_class} state={f.enrichment_state} access={f.public_access} />
                      {f.check_id && <span data-cell="check-id" className="min-w-0 break-all font-mono">{f.check_id}</span>}
                      {/* Explicit full-page escape hatch — the row itself opens the panel. */}
                      <Link
                        to="/investigate/findings/$id"
                        params={{ id: f.id }}
                        onClick={(e) => e.stopPropagation()}
                        onFocus={() => prefetch(f.id)}
                        title="Open the full finding page"
                        className="text-[11px] text-text-3 hover:text-teal"
                      >
                        Open ↗
                      </Link>
                    </div>
                  </td>
                  {/* The evidence stays on phones, stacked under the title: a row
                      with no recorded reason must not look like an evidenced one. */}
                  <td
                    data-cell="why"
                    className={`py-2 max-md:basis-full max-md:pt-0 max-md:pb-2.5 ${isAdmin ? "max-md:pl-[4.5rem]" : "max-md:pl-10"}`}
                  >
                    {whyColumn(f)}
                  </td>
                  <td className="vg-col-optional max-w-[14rem] truncate py-2 font-mono text-[11px] text-text-2" title={f.resource_id}>{f.resource_id ? resourceLabels.get(f.resource_id) : shortenId(f.resource_id)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div ref={sentinelRef} className="h-px" />
          {isFetchingNextPage && <div className="mt-3 text-center text-[11px] text-text-3">Loading…</div>}
          {!hasNextPage && (
            <div className="mt-3 flex items-center justify-center gap-1 text-[11px] text-text-3">
              {footer(items.length)}
            </div>
          )}
        </>
      )}

      <FindingDetailPanel findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} />
    </>
  );
}
