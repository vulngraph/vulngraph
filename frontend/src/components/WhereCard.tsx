import { Link } from "@tanstack/react-router";
import type { FindingContext, FindingWhereLine } from "../lib/api";
import { findingsListSearch } from "../lib/findingLinks";

// WhereCard leads the finding page: what is affected, where it is, whether it
// runs, what it exposes and reaches, where it came from, who owns it and the
// fix. Every line is the server's `where` summary (findingctx/where.go), the
// same text get_finding_context gives an agent; a line whose evidence is
// missing says "unknown" and why, never blank.

const STATE_TONE: Record<string, string> = {
  yes: "bg-orange",
  no: "bg-emerald",
  unknown: "bg-amber",
  possible: "bg-amber",
  known: "bg-teal",
  not_applicable: "bg-text-3",
};

// Whether "yes" is the risky answer. For "running" and "exposure" and "blast",
// yes is what raises the risk; for the descriptive lines there is no tone.
const RISK_LINES = new Set(["running", "exposure", "blast"]);

type LineKey = "location" | "running" | "exposure" | "blast" | "origin" | "owner" | "environment" | "fix";

const ROWS: { key: LineKey; label: string }[] = [
  { key: "location", label: "Where it is" },
  { key: "running", label: "Running" },
  { key: "exposure", label: "Internet" },
  { key: "blast", label: "Blast radius" },
  { key: "origin", label: "Came from" },
  { key: "owner", label: "Owner" },
  { key: "environment", label: "Environment" },
  { key: "fix", label: "Fix" },
];

const ACCOUNT_TYPES = new Set(["aws_account", "gcp_project", "azure_subscription", "cloud_account"]);

// anchors is true on the full finding page, which has the #blast-radius and
// #fix sections those links jump to; the slide-over has neither.
export function WhereCard({ finding: f, className = "", anchors = false, isAdmin = false, sharedCaveats = [] }: { finding: FindingContext; className?: string; anchors?: boolean; isAdmin?: boolean; sharedCaveats?: string[] }) {
  const w = f.where;
  if (!w) return null;
  const accountResourceId = ACCOUNT_TYPES.has(f.resource_type ?? "") ? f.resource_id : undefined;
  // Keep numeric evidence visible even when its overall answer is unknown.
  const compactUnknown = (key: LineKey) => w[key].state === "unknown" && !/\b[1-9]\d*\b/.test(w[key].text);
  const unknown = ROWS.filter(({ key }) => compactUnknown(key));
  return (
    <section
      aria-label="Where this finding is"
      data-testid="where-card"
      className={`min-w-0 rounded-lg border border-border-subtle bg-surface p-3 wrap-anywhere ${className}`}
    >
      <div className="mb-2 min-w-0 text-[14px] font-medium leading-snug text-text wrap-anywhere">
        <LineLinks line={w.what} fallback={w.what.text} accountResourceId={accountResourceId} />
      </div>
      <dl className="grid min-w-0 grid-cols-1 gap-x-3 gap-y-1.5 text-[12px] sm:grid-cols-[7.5rem_minmax(0,1fr)]">
        {ROWS.filter(({ key }) => !compactUnknown(key)).map(({ key, label }) => (
          <Row key={key} name={key} label={label} line={w[key]} accountResourceId={accountResourceId} sharedCaveats={sharedCaveats} extra={<>{extraLink(key, f, anchors)}{isAdmin && declareLink(key, w[key])}</>} />
        ))}
      </dl>
      {unknown.length > 0 && <div className="mt-2 text-[12px] text-amber">
        Not established: {unknown.map(({ label }) => label.toLowerCase()).join(", ")}
        <details className="mt-1"><summary className="cursor-pointer text-text-3">Why these are unknown</summary>
          <dl className="mt-2 grid min-w-0 grid-cols-1 gap-x-3 gap-y-1.5 sm:grid-cols-[7.5rem_minmax(0,1fr)]">
            {unknown.map(({ key, label }) => <Row key={key} name={key} label={label} line={w[key]} accountResourceId={accountResourceId} sharedCaveats={[]} extra={<>{extraLink(key, f, anchors)}{isAdmin && declareLink(key, w[key])}</>} />)}
          </dl>
        </details>
      </div>}
    </section>
  );
}

function Row({ name, label, line, extra, sharedCaveats, accountResourceId }: { name: LineKey; label: string; line: FindingWhereLine; extra?: React.ReactNode; sharedCaveats: string[]; accountResourceId?: string }) {
  const uncertain = line.state === "unknown" || line.state === "possible";
  const tone = RISK_LINES.has(name) || uncertain ? STATE_TONE[line.state] : "";
  const text = sharedCaveats.reduce((s, caveat) => s.replace(caveat, "see Coverage & assumptions"), line.text);
  return (
    <div className="contents" data-testid={`where-${name}`} data-state={line.state}>
      <dt className="pt-px text-[11px] uppercase tracking-wide text-text-3">{label}</dt>
      <dd className="min-w-0 text-text-2 wrap-anywhere">
        {tone && <span aria-hidden className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle ${tone}`} />}
        <span className={uncertain ? "text-amber" : undefined}>{text}</span>
        {(line.links?.length || extra) ? (
          <span className="ml-1.5 inline-flex max-w-full flex-wrap gap-x-2 gap-y-0.5 align-baseline">
            {line.links?.map((l) => <WhereLinkView key={`${l.kind}-${l.id}`} kind={l.kind} id={l.id} label={l.label} accountResourceId={accountResourceId} />)}
            {extra}
          </span>
        ) : null}
      </dd>
    </div>
  );
}

function declareLink(key: LineKey, line: FindingWhereLine): React.ReactNode {
  if (line.state !== "unknown" && !/^(none|unowned|not (?:declared|resolved|known))\b/i.test(line.text)) return null;
  const target = key === "owner" ? ["ownership", "owner"] : key === "origin" ? ["knowledge", "repo"] : key === "environment" ? ["connectors", "env"] : null;
  return target && <Link to="/settings" search={{ sub: target[0] }} className="text-[11px] text-teal hover:underline">+ Declare {target[1]}</Link>;
}

// LineLinks renders the "what" line as one link to its page when it has one.
function LineLinks({ line, fallback, accountResourceId }: { line: FindingWhereLine; fallback: string; accountResourceId?: string }) {
  const first = line.links?.[0];
  if (!first) return <>{fallback}</>;
  return <WhereLinkView kind={first.kind} id={first.id} label={fallback} plain accountResourceId={accountResourceId} />;
}

function WhereLinkView({ kind, id, label, plain, accountResourceId }: { kind: string; id: string; label: string; plain?: boolean; accountResourceId?: string }) {
  const cls = plain ? "text-text hover:text-teal hover:underline" : "text-[11px] text-teal hover:underline";
  const text = plain ? label : `${label} →`;
  if (kind === "finding") {
    return <Link to="/investigate/findings/$id" params={{ id }} className={`min-w-0 wrap-anywhere ${cls}`}>{text}</Link>;
  }
  if (accountResourceId && id === accountResourceId) {
    return <Link to="/investigate/assets" search={{ account_id: [id] }} className={`min-w-0 wrap-anywhere ${cls}`}>{text}</Link>;
  }
  return <Link to="/investigate/assets/$id" params={{ id }} className={`min-w-0 wrap-anywhere ${cls}`}>{text}</Link>;
}

// extraLink adds the in-app link a line has beside the server's: the owner's
// and environment's findings, the blast radius graph and the fix guidance on
// this page.
function extraLink(key: LineKey, f: FindingContext, anchors: boolean): React.ReactNode {
  const cls = "text-[11px] text-teal hover:underline";
  switch (key) {
    case "owner":
      return f.owner_team ? (
        <Link to="/investigate/findings" search={findingsListSearch({ owner: f.owner_team, grouped: false })} className={cls}>
          their findings →
        </Link>
      ) : null;
    case "environment":
      return f.where.environment.state === "known" && f.environment && f.environment !== "unknown" ? (
        <Link to="/investigate/findings" search={findingsListSearch({ environment: f.environment, grouped: false })} className={cls}>
          findings in {f.environment} →
        </Link>
      ) : null;
    case "blast":
      return anchors && (f.blast.count ?? 0) > 0 ? <a href="#blast-radius" className={cls}>graph →</a> : null;
    case "fix":
      return anchors && f.remediation && f.remediation.trim() !== f.where.fix.text ? <a href="#fix" className={cls}>details →</a> : null;
  }
  return null;
}
