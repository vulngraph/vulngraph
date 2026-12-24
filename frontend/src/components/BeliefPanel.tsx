import { Sparkles, Scale } from "lucide-react";
import type { Belief } from "../lib/api";
import { bandLabel } from "../lib/format";
import { humanize } from "../lib/labels";
import { SeverityBadge } from "./ui";

// BeliefPanel renders the belief engine's grounded true-severity verdict for a
// finding: the reconciled severity, how confident/settled it is, how it was
// formed, and the cited evidence behind it. The finding page shows it under
// "How this was decided", after the Where summary and the score factors.
//
// Renders nothing when there is no belief yet (only enriched findings form one).

const CONFIDENCE_CLASS: Record<string, string> = {
  high: "text-emerald",
  medium: "text-amber",
  low: "text-text-3",
};

const STATUS_CLASS: Record<string, string> = {
  confirmed: "border-emerald/30 bg-emerald/10 text-emerald",
  proposed: "border-amber/30 bg-amber/10 text-amber",
  refuted: "border-border-subtle bg-surface-3 text-text-3",
  stale: "border-border-subtle bg-surface-3 text-text-3",
};

// EVIDENCE_SOURCES name the belief engine's evidence sources in plain words.
const EVIDENCE_SOURCES: Record<string, string> = {
  enrich_score: "Risk score",
  must_fix: "Must-fix verdict",
  reachability: "Reachability",
  trust_entry: "Trusted entry point",
  evidence_gap: "Missing evidence",
};

export function evidenceSourceLabel(source: string): string {
  return EVIDENCE_SOURCES[source] ?? humanize(source);
}

// plainClause rewrites the internal band wording a stored clause carries
// ('enriched risk score 97 (band "page")') in the words the page uses.
export function plainClause(clause: string): string {
  return clause
    .replace(/\(band "([a-z_]+)"\)/g, (_, band: string) => `(${bandLabel(band) || `${band} band`})`)
    .replace(/^enriched risk score/, "risk score");
}

// factRepeatsClause reports whether every word of the fact is a whole word of
// the clause, so the chip would only say again what the prose says. Words are
// compared whole: "97" is not repeated by "1997", nor "page" by "pages".
export function factRepeatsClause(fact: string | undefined, clause: string): boolean {
  if (!fact) return true;
  const words = (s: string) => s.toLowerCase().split(/[^a-z0-9.]+/).map((w) => w.replace(/^\.+|\.+$/g, "")).filter(Boolean);
  const text = new Set(words(clause));
  return words(fact).every((w) => text.has(w));
}

export function BeliefPanel({ belief }: { belief: Belief | null | undefined }) {
  if (!belief) return null;

  const adjudicated = belief.provenance === "adjudicator";
  const provenanceDescription = adjudicated
    ? "Decided by an AI review of the full context, because the signals disagreed."
    : "Decided by fixed rules that weigh the risk score against reachability, trusted entry points and the must-fix verdict.";

  return (
    <div className="min-w-0 rounded-lg border border-violet-500/25 bg-violet-500/[0.04] p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-violet-300">
          <Scale className="h-3 w-3" /> True severity
        </span>
        <span
          title={provenanceDescription}
          className={`flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide ${
            adjudicated
              ? "border-violet-500/30 bg-violet-500/10 text-violet-300"
              : "border-border-subtle bg-surface-3 text-text-3"
          }`}
        >
          {adjudicated && <Sparkles className="h-2.5 w-2.5" />}
          {adjudicated ? "AI review" : "rules"}
        </span>
      </div>
      <p className="mb-2 text-[11px] leading-relaxed text-text-3">{provenanceDescription}</p>

      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={belief.severity} />
        <span
          className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide ${
            STATUS_CLASS[belief.status] ?? STATUS_CLASS.stale
          }`}
        >
          {belief.status}
        </span>
        <span className="text-[11px] text-text-3">
          confidence{" "}
          <span className={`font-medium ${CONFIDENCE_CLASS[belief.confidence] ?? "text-text-3"}`}>
            {belief.confidence}
          </span>
        </span>
      </div>

      {belief.claim && (
        <p className="mt-2 text-[13px] leading-relaxed text-text-1 wrap-anywhere">{belief.claim}</p>
      )}

      {belief.evidence && belief.evidence.length > 0 && (
        <div className="mt-3 min-w-0">
          <div className="mb-1 text-[11px] uppercase tracking-wide text-text-3">Based on</div>
          <ul className="min-w-0 space-y-1.5">
            {belief.evidence.map((e, i) => {
              const clause = plainClause(e.clause);
              return (
                <li key={`${e.source}-${i}`} className="flex min-w-0 items-start gap-2 text-[12px] text-text-2" data-testid="belief-evidence">
                  <span className="mt-0.5 shrink-0 text-violet-300/70">·</span>
                  <span className="min-w-0 flex-1 wrap-anywhere">
                    <span className="mr-1.5 text-text-3">{evidenceSourceLabel(e.source)}:</span>
                    {clause}
                    {!factRepeatsClause(e.fact, e.clause) && (
                      <span className="ml-1.5 inline rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-text-3 wrap-anywhere">
                        {e.fact}
                      </span>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
