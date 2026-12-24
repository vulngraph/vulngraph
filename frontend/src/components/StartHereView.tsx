import { ShieldCheck, GitBranch, Cloud } from "lucide-react";
import { useFindings, type FindingFilter } from "../lib/queries";
import { isNarrowed } from "./MustFixView";
import { SCORE_THRESHOLDS } from "../lib/format";
import type { Finding } from "../lib/api";
import { Empty } from "./ui";
import { SafetyBadge } from "./SafetyBadge";
import { FindingWorklist } from "./FindingWorklist";

// StartHereView is the confident-action worklist: the intersection of HIGH SIGNAL
// (meaningful risk score / known-exploited) and SAFE TO FIX on positive evidence
// (live, no dependents, non-production, no internet path — computed at enrich time
// from the graph, no LLM; see internal/app/enrich/safety.go). It answers the two questions
// a freshly-onboarded large environment can't otherwise answer: "what actually
// matters?" and "will fixing it break anything?" — with the evidence for both on
// every row, and one-click bulk suppression once you've decided.
//
// Selection, paging, the table and bulk suppression are shared with Urgent
// via FindingWorklist; the safety evidence column below is what's specific here.
const START_HERE_MIN_SCORE = SCORE_THRESHOLDS.pipeline;

// formatFixTarget turns the compact fix_target hint ("repo:org/name" |
// "console:acct:region") into a rendered "where to fix" line. The finding-detail
// view shows the richer FixLocation; this is the at-a-glance version.
function FixTargetLine({ target }: { target?: string }) {
  if (!target) return null;
  if (target.startsWith("repo:")) {
    const repo = target.slice("repo:".length).replace(/^[a-z_]+:/, "");
    return (
      <span className="inline-flex items-center gap-1 text-[11px] text-text-3">
        <GitBranch className="h-3 w-3 text-teal" />
        Fix in <span className="font-mono text-text-2">{repo}</span> → redeploy
      </span>
    );
  }
  if (target.startsWith("console:")) {
    const where = target.slice("console:".length).replace(":", " · ");
    return (
      <span className="inline-flex items-center gap-1 text-[11px] text-text-3">
        <Cloud className="h-3 w-3 text-text-3" />
        Apply in console <span className="font-mono text-text-2">{where}</span>
      </span>
    );
  }
  return null;
}

// WhySafe renders the "will it break anything?" evidence — the reason this finding
// is classed safe (internal/app/enrich/safety.go classifySafety): the resource is
// still live, nothing routes to or runs as it (0 dependents), it is classified
// non-production, and the reach walk measured no internet path. We state it
// explicitly because that is the confidence the analyst acts on.
function WhySafe({ f }: { f: Finding }) {
  return (
    <div className="flex flex-col gap-0.5">
      <SafetyBadge band={f.safety_class} />
      <span className="text-[11px] text-text-3">
        nothing routes to or runs as this resource · {f.environment || "non-production"} · no internet path{f.unused ? " · inactive" : ""}
      </span>
      <FixTargetLine target={f.fix_target} />
    </div>
  );
}

// filter is the toolbar's shared filters, applied on the server like All's.
export function StartHereView({ filter = {} }: { filter?: FindingFilter }) {
  const query = useFindings({ ...filter, safe: true, min_score: START_HERE_MIN_SCORE, sort: "score" }, { keepPrevious: true });

  return (
    <FindingWorklist
      query={query}
      accent="teal"
      banner={
        <p className="mb-3 text-[11px] text-text-2" title={`Findings scored ${START_HERE_MIN_SCORE} or more, classed safe to fix: the resource is still live, nothing routes to or runs as it, it is tagged non-production, and the graph measured no internet path to it. Exposure checks and identities (root, users, roles) never qualify.`}>
          Low-risk fixes with evidence they&apos;re not internet-facing or production. Unknown never qualifies.
        </p>
      }
      whyHeader={<>Why it&apos;s safe to fix</>}
      whyColumn={(f) => <WhySafe f={f} />}
      emptyState={isNarrowed(filter) ? (
        <Empty message="No quick win matches these filters." />
      ) : (
        <Empty message="No quick wins. A finding lands here only with evidence that it is not internet-facing, not production and safe to fix; a finding whose environment or reach is unknown never does." />
      )}
      footer={(n) => (
        <>
          <ShieldCheck className="h-3 w-3 text-teal" /> {n} quick win{n === 1 ? "" : "s"}
        </>
      )}
    />
  );
}
