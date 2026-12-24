import { ShieldAlert, Zap } from "lucide-react";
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
// "Start here" via FindingWorklist; what is specific to must-fix is the query,
// the banner, the urgency evidence column, and the empty-state probe below.
// filter is the toolbar's shared filters, applied on the server like All's.
export function MustFixView({ filter = {} }: { filter?: FindingFilter }) {
  const query = useFindings({ ...filter, must_fix: true, sort: "score" });
  const narrowed = isNarrowed(filter);

  // An empty must-fix list has two very different causes, which must not both
  // read as "Nothing meets the must-fix bar — that's the goal": either the
  // pipeline assessed everything and nothing qualified (genuinely good news), or
  // enrichment never ran, so must_fix_class is blank everywhere and the filter
  // matches nothing (very bad news). A small unfiltered probe tells them apart:
  // if findings exist but none has been enriched, the bar was never applied.
  const probe = useFindings({ sort: "score", limit: 25 });
  const probed = probe.data?.pages[0]?.items ?? [];
  const pipelineHasNotRun =
    probed.length > 0 && probed.every((f) => f.enrichment_state === "never_enriched");
  const summary = useFindingSummary();

  return (
    <FindingWorklist
      query={query}
      accent="red"
      banner={
        <div className="mb-3 rounded border border-red/20 bg-red/5 px-3 py-2 text-[11px] text-red">
          <span className="font-medium">Must-fix class.</span> Not the score band Home counts: a finding can score in
          the top band and not be here, or be here with a lower score. Findings with a real, <span className="font-medium">internet-reachable</span> attack
          path that is <span className="font-medium">exploitable</span> (known-exploited, an active threat, or privilege escalation) with a
          blast radius of 5+ assets on a resource that still exists, an <span className="font-medium">observed active compromise</span> (such as
          stolen credentials in use) whatever its reach, and <span className="font-medium">credentials</span> leaked in a
          public repository that are not test-mode keys and that GitHub has not found revoked (its validity check reports them
          active, or has not checked). Well-controlled or unreachable issues (e.g. privesc gated by SSO/MFA) are deliberately excluded — this is the
          set that is genuinely urgent, with the evidence on every row.
        </div>
      }
      whyHeader="Why you must fix this now"
      whyColumn={(f) => (
        <span className="inline-flex flex-wrap items-center gap-1.5 text-[11px] text-red">
          <span className="inline-flex items-center gap-1">
            <ShieldAlert className="h-3 w-3" />
            {f.must_fix_reason || "evidence reason not recorded"}
          </span>
          <StalenessNote state={f.enrichment_state} />
        </span>
      )}
      emptyState={
        narrowed ? (
          <Empty message="No must-fix-class finding matches these filters." />
        ) : pipelineHasNotRun ? (
          <Empty message="This list is empty because enrichment has not run — not because nothing is urgent. Findings exist, but none has been assessed, so the must-fix bar has not been applied to anything yet. Treat this as unknown risk, not zero risk." />
        ) : (
          <Empty message={mustFixEmptyMessage(summary.data, summary.isError)} />
        )
      }
      footer={(n) => (
        <>
          <Zap className="h-3 w-3 text-red" /> {n} must-fix-class finding{n === 1 ? "" : "s"}
        </>
      )}
    />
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
  const head = "No finding is currently classed must-fix.";
  if (failed || !summary) {
    return `${head} How many findings are unclassified could not be loaded, so this is not an all-clear.`;
  }
  const byClass = summary.by_must_fix_class ?? {};
  const unclassed = byClass[""] ?? 0;
  const elevated = byClass.elevated ?? 0;
  const parts: string[] = [];
  if (unclassed > 0) {
    parts.push(`${unclassed.toLocaleString()} finding${unclassed === 1 ? " has" : "s have"} no must-fix class yet (not enriched, or reach or blast evidence was missing), so ${unclassed === 1 ? "it was" : "they were"} not weighed`);
  }
  if (elevated > 0) {
    parts.push(`${elevated.toLocaleString()} ${elevated === 1 ? "is" : "are"} elevated: an urgent signal whose reach or blast is unknown or below the bar`);
  }
  if (parts.length === 0) return `${head} Every open finding has a class. Check 'Start here' for safe quick wins.`;
  return `${head} ${parts.join("; ")}. This is not evidence that nothing is reachable or exploitable.`;
}
