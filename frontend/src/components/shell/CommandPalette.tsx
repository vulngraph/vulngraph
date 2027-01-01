import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Search } from "lucide-react";
import { MIN_FINDING_SEARCH, useSearchAssets, useSearchFindings } from "../../lib/queries";
import { ScoreBadge, Skeleton } from "../ui";
import { NAV_GROUPS, type NavItem } from "./navItems";
import type { CypherExample } from "../../lib/queryLibrary";

// One row the palette can open.
type Hit = {
  key: string;
  label: string;
  detail?: string;
  badge?: ReactNode;
  go: () => void;
};

type Section = {
  title: string;
  hits: Hit[];
  // pending: the read is still in flight; failed: it errored. Neither is
  // shown as "no matches".
  pending?: boolean;
  failed?: boolean;
};

// useDebounced settles a value that changes on every keystroke, so the search
// reads once the typing pauses.
function useDebounced<T>(value: T, ms: number): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return settled;
}

function pageHits(term: string, isAdmin: boolean, go: (i: NavItem) => void): Hit[] {
  const t = term.toLowerCase();
  return NAV_GROUPS.flatMap((g) => g.items)
    .filter((i) => (isAdmin || !i.adminOnly) && (!t || i.label.toLowerCase().includes(t)))
    .slice(0, t ? 6 : 8)
    .map((i) => ({ key: `page:${i.id}`, label: i.label, detail: "Page", go: () => go(i) }));
}

// CommandPalette is the global search (Cmd-K or Ctrl-K, or /): pages by name,
// and findings, assets and repositories through the API. Arrow keys move,
// Enter opens, Escape closes.
export function CommandPalette({ isAdmin, onClose }: { isAdmin: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [active, setActive] = useState(0);
  const [graphMatches, setGraphMatches] = useState<{ term: string; items: CypherExample[]; failed?: boolean }>({ term: "", items: [] });
  const inputRef = useRef<HTMLInputElement>(null);
  const term = useDebounced(text.trim(), 180);
  const searching = [...term].length >= MIN_FINDING_SEARCH;

  // Keep the Cypher catalogue out of the shell's initial bundle. Load it only
  // when the palette has enough text to offer graph queries.
  useEffect(() => {
    const query = text.trim();
    if ([...query].length < 3) return;
    let cancelled = false;
    void import("../../lib/searchQueryLibrary").then(({ searchQueryLibrary }) => {
      if (!cancelled) setGraphMatches({ term: query, items: searchQueryLibrary(query).slice(0, 4) });
    }).catch(() => { if (!cancelled) setGraphMatches({ term: query, items: [], failed: true }); });
    return () => { cancelled = true; };
  }, [text]);

  const findings = useSearchFindings(searching ? term : "");
  const resources = useSearchAssets(searching ? term : "", "resource");
  const repos = useSearchAssets(searching ? term : "", "code");

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    inputRef.current?.focus();
    return () => {
      if (opener && opener.isConnected) opener.focus();
    };
  }, []);

  const sections: Section[] = useMemo(() => {
    const open = (fn: () => void) => () => {
      onClose();
      fn();
    };
    const out: Section[] = [
      {
        title: "Pages",
        hits: pageHits(text.trim(), isAdmin, (i) =>
          open(() => void navigate({ to: i.to, search: i.sub ? { sub: i.sub } : undefined }))(),
        ),
      },
    ];
    const trimmed = text.trim();
    if (searching) {
    out.push({
      title: "Findings",
      pending: findings.isFetching && !findings.data,
      failed: findings.isError,
      hits: (findings.data?.items ?? []).map((f) => ({
        key: `finding:${f.id}`,
        label: f.title,
        detail: f.resource_id,
        badge: <ScoreBadge score={f.score ?? 0} band={f.score_band} />,
        go: open(() => void navigate({ to: "/investigate/findings/$id", params: { id: f.id } })),
      })),
    });
    for (const [title, q] of [["Assets", resources], ["Repositories", repos]] as const) {
      out.push({
        title,
        pending: q.isFetching && !q.data,
        failed: q.isError,
        hits: (q.data?.items ?? []).map((a) => ({
          key: `asset:${a.id}`,
          label: a.name || a.id,
          detail: [a.type, a.account_id || a.region].filter(Boolean).join(" · "),
          go: open(() => void navigate({ to: "/investigate/assets/$id", params: { id: a.id } })),
        })),
      });
    }
    }
    if ([...trimmed].length >= 3) {
      out.push({ title: "Graph Queries", pending: graphMatches.term !== trimmed, failed: graphMatches.term === trimmed && graphMatches.failed, hits: (graphMatches.term === trimmed ? graphMatches.items : []).map((q) => ({
        key: `query:${q.id}`, label: q.label, detail: q.category,
        go: open(() => void navigate({ to: "/investigate/graph", search: { q: q.cypher, autorun: "1" } })),
      })) });
      out.push({ title: "Assistant", hits: [{
        key: "ask-ai", label: `Ask Vulngraph AI: ${trimmed}`,
        go: open(() => window.dispatchEvent(new CustomEvent("graph:chat-open", { detail: { message: trimmed, wide: true } }))),
      }] });
    }
    return out;
  }, [text, isAdmin, searching, findings, resources, repos, navigate, onClose, graphMatches]);

  const flat = sections.flatMap((s) => s.hits);
  const current = Math.min(active, Math.max(flat.length - 1, 0));
  useEffect(() => setActive(0), [text]);

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((current + 1) % Math.max(flat.length, 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((current - 1 + flat.length) % Math.max(flat.length, 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      flat[current]?.go();
    }
  }

  let index = -1;
  return (
    <>
      <div aria-hidden="true" onClick={onClose} className="vg-scrim fixed inset-0 z-50" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Search"
        onKeyDown={onKeyDown}
        className="vg-popover vg-overlay-text fixed left-1/2 top-[12vh] z-50 w-[min(640px,calc(100vw-32px))] -translate-x-1/2 p-0"
      >
        <div className="flex items-center gap-2 border-b border-border-subtle px-3 py-2.5">
          <Search className="h-4 w-4 shrink-0 text-text-3" aria-hidden="true" />
          <input
            ref={inputRef}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search findings, assets, repositories and pages…"
            aria-label="Search"
            aria-controls="vg-search-results"
            aria-activedescendant={flat[current] ? `vg-hit-${current}` : undefined}
            className="min-w-0 flex-1 bg-transparent text-[14px] text-text outline-none placeholder:text-text-3"
          />
          <kbd className="vg-kbd">Esc</kbd>
        </div>
        <div id="vg-search-results" role="listbox" aria-label="Results" className="max-h-[60vh] overflow-y-auto py-1">
          {sections.map((s) => (
            <div key={s.title} role="group" aria-label={s.title} className="py-1">
              <div className="px-3 pb-1 pt-1.5 text-[11px] font-medium uppercase tracking-wider text-text-3">{s.title}</div>
              {s.pending && (
                <div aria-busy="true" className="space-y-1.5 px-3 py-1">
                  <span className="sr-only">Searching…</span>
                  <Skeleton className="h-5 w-3/4" />
                  <Skeleton className="h-5 w-1/2" />
                </div>
              )}
              {s.failed && <div className="px-3 py-1.5 text-[12px] text-red">Could not search {s.title.toLowerCase()}.</div>}
              {!s.pending && !s.failed && s.hits.length === 0 && (
                <div className="px-3 py-1.5 text-[12px] text-text-3">No matches.</div>
              )}
              {s.hits.map((h) => {
                index++;
                const i = index;
                const selected = i === current;
                return (
                  <div
                    key={h.key}
                    id={`vg-hit-${i}`}
                    role="option"
                    aria-selected={selected}
                    onMouseMove={() => setActive(i)}
                    onClick={h.go}
                    className={`flex cursor-pointer items-center gap-3 px-3 py-1.5 ${selected ? "bg-surface-3" : ""}`}
                  >
                    {h.badge && <span className="shrink-0 scale-75">{h.badge}</span>}
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] text-text">{h.label}</span>
                      {h.detail && <span className="block truncate text-[11px] text-text-3">{h.detail}</span>}
                    </span>
                  </div>
                );
              })}
            </div>
          ))}
          {!searching && text.trim().length > 0 && (
            <div className="px-3 py-1.5 text-[12px] text-text-3">
              Type {MIN_FINDING_SEARCH} or more characters to search findings and assets.
            </div>
          )}
        </div>
      </div>
    </>
  );
}
