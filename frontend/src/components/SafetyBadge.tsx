import { GitBranch, Cloud, Eye, ShieldCheck, ShieldAlert, ShieldQuestion } from "lucide-react";

// Safety band = how likely applying the fix is to break something (respond/impact.go).
// The inverse of attack blast radius: "what depends on this that a fix could disrupt".
export type SafetyBand = "safe" | "caution" | "risky";

export type FixLocation = {
  kind?: string; // source_repo | cloud_console
  repo?: string;
  confidence?: string;
  account?: string;
  region?: string;
  hint?: string;
};

const SAFETY_META: Record<SafetyBand, { label: string; cls: string; icon: typeof ShieldCheck }> = {
  safe:    { label: "Safe to fix",  cls: "border-teal/30 bg-teal/10 text-teal",   icon: ShieldCheck },
  caution: { label: "Verify first", cls: "border-amber/30 bg-amber/10 text-amber", icon: ShieldQuestion },
  risky:   { label: "Risky",        cls: "border-red/30 bg-red/10 text-red",       icon: ShieldAlert },
};

function isBand(v?: string): v is SafetyBand {
  return v === "safe" || v === "caution" || v === "risky";
}

// SafetyBadge renders the safe-to-fix band as a colored pill. Renders nothing for
// an unknown/empty band so callers can drop it in unconditionally. The band
// grades a change, so a decision that only observes (read-only) carries no
// "safe to fix" claim: pass its action class and the pill says read-only.
export function SafetyBadge({ band, actionClass, className = "" }: { band?: string; actionClass?: string; className?: string }) {
  if (actionClass === "observe") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded border border-border-subtle bg-surface-3 px-1.5 py-0.5 text-[11px] font-medium uppercase text-text-2 ${className}`}
        title="Observe only reads: nothing is changed, so there is no fix whose safety to grade"
      >
        <Eye className="h-3 w-3" /> Read-only
      </span>
    );
  }
  if (!isBand(band)) return null;
  const m = SAFETY_META[band];
  const Icon = m.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${m.cls} ${className}`}
      title="How risky applying the fix is — based on what depends on this resource and whether it looks used"
    >
      <Icon className="h-3 w-3" /> {m.label}
    </span>
  );
}

// FixSafetyInput is what one safety statement is built from: the finding's
// safety band (the same safety_class the Start-here list badge shows), the
// proposed action when a decision exists, and the live dependents read.
export type FixSafetyInput = {
  band?: string;
  actionClass?: string;
  dependents?: number;
  dependentsKnown?: boolean;
  // dependents is a floor: the resource type's dependents are only partly
  // modelled (a security group, an instance), or the read was cut.
  dependentsLowerBound?: boolean;
  environment?: string;
  internetFacing?: boolean;
};

// What the proposed fix does to the resource. Without a decision the fix is
// the finding's remediation text, which says nothing structured about removal.
function actionClause(actionClass?: string): string {
  switch (actionClass) {
    case "destroy":
      return "The proposed fix removes the resource";
    case "isolate":
      return "The proposed fix isolates the resource";
    case "modify":
    case "remediate":
      return "The proposed fix changes the resource's configuration and keeps it";
    default:
      return "No fix has been proposed yet";
  }
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

// fixSafetyStatement is the one sentence beside the safety badge. It is built
// from the same band the badge shows, so the two never disagree, and it says
// what the fix does instead of assuming every fix removes something. Unknown
// dependents are stated as unknown, never as zero.
export function fixSafetyStatement(i: FixSafetyInput): string {
  if (i.actionClass === "observe") {
    return "The proposed action only reads: nothing is changed, so nothing can break.";
  }
  const removes = i.actionClass === "destroy" || i.actionClass === "isolate";
  const deps = i.dependents ?? 0;
  const atLeast = i.dependentsLowerBound ? "at least " : "";
  let depClause: string;
  if (i.dependentsKnown === false) {
    depClause = "what depends on it could not be read in full, so treat it as possibly depended on";
  } else if (deps === 0 && i.dependentsLowerBound) {
    // A zero floor is no answer: "nothing depends on it" would read as clean.
    depClause = "nothing modelled depends on it, but that is a lower bound, so treat it as possibly depended on";
  } else if (deps === 0) {
    depClause = removes
      ? "nothing in the graph depends on it, so removing or isolating it should not break another asset"
      : "nothing in the graph depends on it";
  } else {
    depClause = `${atLeast}${plural(deps, "asset depends", "assets depend")} on it${removes ? " and can break" : ", so check them before the change"}`;
  }
  const head = `${actionClause(i.actionClass)}; ${depClause}.`;

  switch (i.band) {
    case "safe":
      if (i.dependentsKnown === false || deps > 0 || i.dependentsLowerBound) {
        return `${head} It was graded safe to fix when it was last scored, but the live read above disagrees: verify first.`;
      }
      return `${head} Graded safe to fix: it is live, classified non-production, and the graph measured no internet path to it.`;
    case "caution": {
      return `${head} Verify first: its environment, internet reach or usage is not positively known to be safe, or the finding is about exposure or an identity.`;
    }
    case "risky": {
      const why = [
        deps > 0 && i.dependentsKnown !== false ? atLeast + plural(deps, "dependent", "dependents") : "",
        i.environment === "prod" ? "production" : "",
        i.internetFacing ? "internet-facing" : "",
      ].filter(Boolean);
      return `${head} Risky: ${why.length > 0 ? why.join(", ") : "it is depended on, in production, or internet-facing"}.`;
    }
    default:
      return `${head} Not graded: the safety of a fix to this resource could not be assessed.`;
  }
}

// repoCaveat is the caveat shown beside a deploying repo. The link is a
// correlation and only "high" is confirmed: every other grade, and a link that
// states none, is a match to verify — the weaker the evidence, the louder.
export function repoCaveat(confidence?: string): string | null {
  switch (confidence) {
    case "high":
      return null;
    case "medium":
      return "verify repo";
    case "low":
      return "weak match — verify repo";
    default:
      return "unverified — verify repo";
  }
}

// FixLocationLine renders "where to apply the fix" — the deploying repo (change +
// redeploy) or the cloud console when there is no IaC owner. Renders nothing when
// there is no location to point at.
export function FixLocationLine({ fix, className = "" }: { fix?: FixLocation | null; className?: string }) {
  if (!fix || !fix.kind) return null;
  if (fix.kind === "source_repo" && fix.repo) {
    const caveat = repoCaveat(fix.confidence);
    return (
      <span className={`inline-flex min-w-0 max-w-full flex-wrap items-center gap-1 text-[11px] text-text-3 ${className}`} title={fix.hint}>
        <GitBranch className="h-3 w-3 text-teal" />
        Fix in <span className="min-w-0 font-mono text-text-2 wrap-anywhere">{fix.repo}</span> → redeploy
        {caveat && <span className="text-amber">({caveat})</span>}
      </span>
    );
  }
  if (fix.kind === "cloud_console") {
    const where = [fix.account, fix.region].filter(Boolean).join(" · ");
    return (
      <span className={`inline-flex min-w-0 max-w-full flex-wrap items-center gap-1 text-[11px] text-text-3 ${className}`} title={fix.hint}>
        <Cloud className="h-3 w-3 text-text-3" />
        Apply in console{where ? <span className="min-w-0 font-mono text-text-2 wrap-anywhere">{where}</span> : null}
        <span className="text-text-3">— no IaC owner</span>
      </span>
    );
  }
  return null;
}
