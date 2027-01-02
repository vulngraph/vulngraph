import { Zap } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { urgentChips } from "../lib/urgency";
import { useFindings, useFindingSummary, type FindingFilter } from "../lib/queries";
import type { FindingSummary } from "../lib/api";
import { Empty } from "./ui";
import { FindingWorklist } from "./FindingWorklist";
import { StalenessNote } from "./MustFixBadge";

// MustFixView is the evidence-backed "fix this NOW" worklist: the tier
// computed at enrich from what an attacker can ACTUALLY do — a real internet-
// reachable attack path to the resource, exploitability (KEV / active threat /
// privilege escalation), and a non-trivial blast radius; or a non-test-mode
// credential leaked in a public repository that GitHub has not found revoked. It is the counterpart to "Start
// here" (safe quick wins): this is the small, defensible set that is genuinely
// urgent, with the evidence for WHY on every row — and, crucially, it excludes the
// longstanding-but-controlled/unreachable noise (e.g. IAM privesc behind SSO)
// that a raw high score would otherwise surface.
//
// The selection/table/bulk-suppress/infinite-scroll machinery is shared with
// Quick wins via FindingWorklist; what is specific to Urgent is the query,
// the banner, the urgency evidence column, and the summary-based empty state.
// filter is the toolbar's shared filters, applied on the server like All's.
export function MustFixView({ filter = {} }: { filter?: FindingFilter }) {
  const query = useFindings({ ...filter, must_fix: true, sort: "score" }, { keepPrevious: true });
  const narrowed = isNarrowed(filter);

  const summary = useFindingSummary();

  return (
    <FindingWorklist
      query={query}
      accent="red"
      banner={
        <p className="mb-3 text-[11px] text-text-2" title="Not the score band Home counts: a finding can score in the top band and not be here, or be here with a lower score. Well-controlled or unreachable issues (e.g. privesc gated by SSO/MFA) are excluded.">
          Real exploitable attack path, active threat, or exposed credential.
        </p>
      }
      whyHeader="Why urgent"
      whyColumn={(f) => (
        <div className="text-[11px]">
          <span className="inline-flex flex-wrap items-center gap-1.5 text-red">
          {urgentChips(f.must_fix_reason).map((c) => (
            <span key={c} data-chip="why-urgent" className="font-medium">{c === "leaked key, validity unknown" ? "Publicly exposed key" : c}</span>
          ))}
          </span>
          {f.must_fix_reason && /blast radius unmeasured/i.test(f.must_fix_reason) && <span className="ml-1.5 text-amber">{f.must_fix_reason.match(/blast radius unmeasured(?: beyond a floor of \d+)?/i)?.[0]}</span>}
          {f.must_fix_reason && /validity unknown/i.test(f.must_fix_reason) && <span className="ml-1.5 text-amber">validity unknown</span>}
          {!f.must_fix_reason && <span className="text-amber">evidence reason not recorded</span>}
          {(f.must_fix_reason || f.check_id) && <details><summary className="cursor-pointer text-text-3">Details</summary>{f.must_fix_reason && <p className="text-text-2">{f.must_fix_reason}</p>}{f.check_id && <p className="min-w-0 break-all font-mono text-text-3">{f.check_id}</p>}</details>}
          <StalenessNote state={f.enrichment_state} />
        </div>
      )}
      emptyState={
        narrowed ? (
          <Empty message="No urgent finding matches these filters." />
        ) : (
          <div>
            <Empty message={summary.isPending ? "Loading urgency breakdown…" : mustFixEmptyMessage(summary.data, summary.isError)} />
            <ElevatedLink summary={summary.data} />
          </div>
        )
      }
      footer={(n) => (
        <>
          <Zap className="h-3 w-3 text-red" /> {n} urgent finding{n === 1 ? "" : "s"}
        </>
      )}
    />
  );
}

// ElevatedLink offers the elevated set from an empty Urgent tab: findings with
// an urgent signal whose reach or blast evidence is unknown or below the bar.
export function ElevatedLink({ summary }: { summary: FindingSummary | undefined }) {
  const n = summary?.by_must_fix_class?.elevated ?? 0;
  if (n === 0) return null;
  return (
    <p className="mt-2 text-center text-[11px]">
      <Link to="/investigate/findings" search={{ view: "all", class: "elevated", grouped: false }} className="text-teal hover:underline">
        {n.toLocaleString()} elevated: exploitable but reach or blast unknown →
      </Link>
    </p>
  );
}

// isNarrowed reports whether any shared filter is set, so an empty list is
// said to be empty under the filters rather than empty outright.
export function isNarrowed(filter: FindingFilter): boolean {
  return Object.values(filter).some((v) => (Array.isArray(v) ? v.length > 0 : !!v));
}

// mustFixEmptyMessage says only what an empty list proves: nothing is
// currently classed must-fix. It never asserts that nothing is reachable or
// exploitable, because a finding with no class (never enriched, or its reach or
// blast unknown) was not weighed, and an elevated one carries an urgent signal
// whose evidence fell short of the bar or is unknown. It names how many of each.
export function mustFixEmptyMessage(summary: FindingSummary | undefined, failed: boolean): string {
  const head = "No finding is currently urgent.";
  if (failed || !summary?.by_must_fix_class) {
    return `${head} How many findings are unclassified could not be loaded, so this is not an all-clear.`;
  }
  const byClass = summary.by_must_fix_class;
  const unclassed = byClass.unknown ?? 0;
  const elevated = byClass.elevated ?? 0;
  const unproven = byClass.unproven ?? 0;
  const parts: string[] = [];
  if (unclassed > 0) {
    parts.push(`${unclassed.toLocaleString()} finding${unclassed === 1 ? " has" : "s have"} no urgency class yet (not enriched, or reach or blast evidence was missing), so ${unclassed === 1 ? "it was" : "they were"} not weighed`);
  }
  if (elevated > 0) {
    parts.push(`${elevated.toLocaleString()} ${elevated === 1 ? "is" : "are"} elevated: an urgent signal whose reach or blast is unknown or below the bar`);
  }
  if (unproven > 0) {
    parts.push(`${unproven.toLocaleString()} ${unproven === 1 ? "is a privilege-escalation path" : "are privilege-escalation paths"} whose escalation was not measured (unproven)`);
  }
  if ((summary.unenriched ?? 0) > 0 && unclassed === 0) {
    parts.push(`${summary.unenriched!.toLocaleString()} findings await enrichment and may not have an urgency class`);
  }
  if (parts.length === 0) return `${head} Every open finding has a class. Check Quick wins for low-risk fixes.`;
  return `${head} ${parts.join("; ")}. This is not evidence that nothing is reachable or exploitable.`;
}
