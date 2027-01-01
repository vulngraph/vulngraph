import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { ChevronRight, Sparkles } from "lucide-react";
import { useCompliance, useFindingClusters, useIsAdmin, useRevokeIntended } from "../lib/queries";
import { ExpiryLabel } from "../components/SuppressionExpiry";
import { CheckResources } from "./ComplianceResources";
import type { ComplianceCoverage, FindingCluster } from "../lib/api";
import { Empty, ErrorNote, KevBadge, Loading, PageHeader, ScoreBadge, SeverityBadge } from "../components/ui";
import { openAssistant } from "../lib/assistant";
import { excludedRegionsText, staleCloudReason } from "../lib/cloudEvidence";
import { findingsListSearch } from "../lib/findingLinks";
import { timeAgo } from "../lib/format";
import { ConnectSourceNotice, useNoConnectors } from "../components/ConnectSourceNotice";
import { ComplianceRequirements } from "./ComplianceRequirements";
import { UncoveredClusters } from "../components/KubernetesCoverage";

type ControlStatus = ComplianceCoverage["controls"][number];
type FailingCheck = ControlStatus["failing_checks"][number];
type Cloud = ComplianceCoverage["clouds"][number];
type Exception = ControlStatus["exceptions"][number];

// FRAMEWORK_GLOSSARY says what each framework tag is. The tags say which
// framework a control's checks speak to; they are not an audit of it.
const FRAMEWORK_GLOSSARY: Record<string, string> = {
  CIS: "Center for Internet Security cloud benchmarks: vendor-neutral hardening baselines.",
  SOC2: "AICPA Trust Services Criteria: the security controls a SOC 2 audit evaluates.",
  "PCI-DSS": "Payment Card Industry Data Security Standard: applies only where cardholder data is stored, processed or transmitted.",
  HIPAA: "U.S. safeguards for protected health information: applies only where you hold PHI.",
};

const CLOUD_NAMES: Record<string, string> = {
  aws: "AWS", gcp: "GCP", azure: "Azure", kubernetes: "Kubernetes", github: "GitHub",
  cloudflare: "Cloudflare", oci: "OCI", google: "Google Workspace", okta: "Okta",
};
function cloudName(p: string): string {
  return CLOUD_NAMES[p] ?? p;
}

// PROVIDER_TAGS gives each control row a short provider label derived from its
// ID ("CIS-AWS-4.1" → AWS). A reading aid only: never used to count or filter.
const PROVIDER_TAGS: [RegExp, string][] = [
  [/-AWS-|-AWS$/i, "AWS"],
  [/-GCP-|-GCP$/i, "GCP"],
  [/-AZ-/i, "Azure"],
  [/-K8S-/i, "Kubernetes"],
  [/-GH-/i, "GitHub"],
  [/-DNS-/i, "DNS"],
];
function providerOf(id: string): string | null {
  for (const [re, label] of PROVIDER_TAGS) {
    if (re.test(id)) return label;
  }
  return null;
}

const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const BAND_ORDER = ["page", "high", "pipeline", "monitor"];

// gradedMax is the worst severity a failing check's findings were graded at,
// "" when the grading was not measured. Never the catalog severity.
function gradedMax(f: FailingCheck): string {
  return f.graded?.max_severity ?? "";
}

// severityRank ranks a failing check by how its findings were graded. An
// ungraded check (graded null) is unknown, not severity 0: it ranks at the
// worst its catalog severity says it can mean, so an unread grading never
// sorts a control below every measured one.
function severityRank(f: FailingCheck): number {
  return f.graded ? (SEVERITY_RANK[gradedMax(f)] ?? 0) : (SEVERITY_RANK[f.catalog_severity] ?? 0);
}

// countsLabel lists counts in a fixed order, then any key the order does not name.
function countsLabel(counts: Record<string, number>, order: string[]): string {
  const keys = [...order.filter((k) => counts[k]), ...Object.keys(counts).filter((k) => !order.includes(k) && counts[k]).sort()];
  return keys.map((k) => `${counts[k]} ${k}`).join(" · ");
}

// gradedLabel says how a failing check's findings were graded, by severity and
// by score band, or that the grading is unknown.
function gradedLabel(f: FailingCheck): string {
  const g = f.graded;
  if (!g) return "grading unknown";
  const bands = countsLabel(g.by_score_band, BAND_ORDER);
  const scored = [bands, g.unscored ? `${g.unscored} not scored yet` : ""].filter(Boolean).join(" · ");
  return `${g.findings} finding${g.findings !== 1 ? "s" : ""} graded ${countsLabel(g.by_severity, SEVERITY_ORDER)}` +
    (scored ? `; score band ${scored}` : "");
}

// impact orders failing controls: the worst graded severity among the failing
// checks' findings, then how many resources fail (an unknown count sorts as if
// none, after every measured one of the same severity), then the worst
// enriched score.
function impact(c: ControlStatus, clusters: Map<string, FindingCluster>): [number, number, number] {
  const sev = Math.max(0, ...c.failing_checks.map(severityRank));
  const score = Math.max(0, ...c.failing_checks.map((f) => clusters.get(f.check_id)?.max_score ?? 0));
  return [sev, c.failing_resources ?? -1, score];
}
function byImpact(clusters: Map<string, FindingCluster>) {
  return (a: ControlStatus, b: ControlStatus) => {
    const x = impact(a, clusters);
    const y = impact(b, clusters);
    return y[0] - x[0] || y[1] - x[1] || y[2] - x[2] || a.control.id.localeCompare(b.control.id);
  };
}

function resourcesLabel(n: number | null): string {
  if (n === null) return "resources unknown";
  return `${n} resource${n !== 1 ? "s" : ""}`;
}

// declaredWithoutLiveEvidence: the control has IaC declarations and no live
// result at all. A failing, passing or partial control has live evidence, so
// its declarations are "also declared in code".
function declaredWithoutLiveEvidence(c: ControlStatus): boolean {
  return (c.state === "not_assessed" || c.state === "out_of_scope") && (c.declared_checks ?? []).length > 0;
}

// ComplianceLegend explains the method and the frameworks this deployment
// reports (PCI-DSS and HIPAA only when COMPLIANCE_FRAMEWORKS enables them).
function ComplianceLegend({ frameworks }: { frameworks: string[] }) {
  return (
    <div className="space-y-3 rounded-lg border border-border-subtle bg-surface-2 p-3">
      <p className="text-[11px] leading-snug text-text-3">
        A control fails when one of its checks has an open finding on a live resource. It passes only when
        every one of its checks read every live resource it applies to, on a cloud whose connectors synced
        fully, and found nothing. Anything less is not assessed: no finding is not evidence of compliance
        when nothing was looked at. This is baseline coverage from the current posture, not a certified audit.
      </p>
      <p className="text-[11px] leading-snug text-text-3">
        A misconfiguration found only in a repository's Terraform or manifests is shown as "declared in code":
        the code may be a sample, a fork or a module that was never applied, so it never fails a control.
        Controls for clouds with no connector are out of scope and kept apart.
      </p>
      <div className="grid gap-2 sm:grid-cols-2">
        {Object.entries(FRAMEWORK_GLOSSARY).filter(([fw]) => frameworks.includes(fw)).map(([fw, desc]) => (
          <div key={fw} className="flex items-start gap-2">
            <span className="mt-0.5 shrink-0 rounded border border-border-subtle bg-surface px-1.5 py-0.5 text-[11px] font-medium text-text">
              {fw}
            </span>
            <p className="text-[11px] leading-snug text-text-3">{desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

type Filters = { framework: string; q: string };

// parseFilters reads every filter off the URL, so a view is shareable and
// survives a reload.
function parseFilters(sp: Record<string, unknown>): Filters {
  const str = (k: string) => (sp[k] == null ? "" : String(sp[k]));
  return { framework: str("framework"), q: str("q") };
}

export function Compliance() {
  const [showLegend, setShowLegend] = useState(false);
  const { data, isLoading, isError, error } = useCompliance();
  const noConnectors = useNoConnectors();
  const clusters = useFindingClusters();
  const clustersByCheck = useMemo(() => {
    const m = new Map<string, FindingCluster>();
    for (const c of clusters.data?.items ?? []) m.set(c.check_id, c);
    return m;
  }, [clusters.data]);

  const { location } = useRouterState();
  const navigate = useNavigate();
  const { framework: frameworkFilter, q } = useMemo(
    () => parseFilters(location.search as Record<string, unknown>),
    [location.search]
  );
  const searchRef = useRef(location.search as Record<string, unknown>);
  searchRef.current = location.search as Record<string, unknown>;

  function setParams(updates: Record<string, string>) {
    const next: Record<string, unknown> = { ...searchRef.current };
    for (const [key, value] of Object.entries(updates)) {
      if (value === "") delete next[key];
      else next[key] = value;
    }
    void navigate({ to: "/compliance", search: next as Record<string, string> });
  }

  // Search input: local state for keystrokes, debounced into the URL.
  const [qInput, setQInput] = useState(q);
  const committedQ = useRef(q);
  useEffect(() => {
    if (q !== committedQ.current) {
      committedQ.current = q;
      setQInput(q);
    }
  }, [q]);
  useEffect(() => {
    if (qInput === committedQ.current) return;
    const t = setTimeout(() => {
      committedQ.current = qInput;
      setParams({ q: qInput });
    }, 300);
    return () => clearTimeout(t);
  }, [qInput]);

  const all = data?.controls ?? [];
  const searchLower = q.trim().toLowerCase();
  // Every section and every count below reads this one filtered list, so a
  // framework or search filter can never leave a header counting rows it hides.
  const visible = all.filter((c) => {
    if (frameworkFilter && !c.control.frameworks.includes(frameworkFilter)) return false;
    if (searchLower) {
      const haystack = `${c.control.title} ${c.control.id} ${c.control.check_ids.join(" ")}`.toLowerCase();
      if (!haystack.includes(searchLower)) return false;
    }
    return true;
  });
  const failing = visible.filter((c) => c.state === "failing").sort(byImpact(clustersByCheck));
  const unassessed = visible.filter((c) => c.state === "not_assessed" || c.state === "partial");
  const passing = visible.filter((c) => c.state === "passing");
  const outOfScope = visible.filter((c) => c.state === "out_of_scope");
  const declaredOnly = visible.filter(declaredWithoutLiveEvidence).length;

  return (
    <div>
      <div className="flex items-start justify-between gap-4">
        <PageHeader
          title="Posture"
          subtitle="Which benchmark controls fail on your estate, on which resources, and what to fix first."
        />
        <button
          onClick={() => setShowLegend((v) => !v)}
          className="mt-1 shrink-0 text-[11px] text-text-3 underline decoration-dotted hover:text-teal"
        >
          {showLegend ? "hide" : "what does this measure?"}
        </button>
      </div>
      {showLegend && (
        <div className="mb-4">
          <ComplianceLegend frameworks={(data?.frameworks ?? []).map((f) => f.framework)} />
        </div>
      )}
      {noConnectors && <ConnectSourceNotice variant="banner" />}
      <UncoveredClusters defaultCollapsed={true} />
      {isLoading && <Loading />}
      {isError && <ErrorNote message={(error as Error).message} />}
      {clusters.isError && (
        <ErrorNote message={`Could not load the finding data behind these controls: ${(clusters.error as Error)?.message ?? "unknown error"}. Scores are missing; the counts and fixes below still come from the compliance read.`} />
      )}
      {data && all.length === 0 && <Empty message="No controls evaluated yet." />}
      {data && all.length > 0 && (
        <>
          <ScopeSummary clouds={data.clouds} outOfScope={all.filter((c) => c.state === "out_of_scope")} />

          <div className="mb-4 rounded-lg border border-border-subtle bg-surface px-4 py-3" data-testid="posture-headline">
            <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
              <span className="text-sm text-text">
                <span className="font-display text-2xl tabular-nums text-red">{failing.length}</span> failing
              </span>
              <span className="text-sm text-text-2">
                <span className="font-display text-xl tabular-nums">{passing.length}</span> passing
              </span>
              <span className="text-sm text-text-2">
                <span className="font-display text-xl tabular-nums">{unassessed.length}</span> can't be assessed yet
              </span>
              <span className="text-[11px] text-text-3">
                of the {visible.length - outOfScope.length} control{visible.length - outOfScope.length !== 1 ? "s" : ""} that apply to this estate
              </span>
              {declaredOnly > 0 && (
                <span
                  className="rounded border border-dashed border-border-subtle px-2 py-0.5 text-[11px] font-medium text-text-3"
                  data-testid="declared-only"
                  title="Controls with a misconfiguration only declared in code (IaC). Not live evidence and not counted as failing."
                >
                  {declaredOnly} declared in code only
                </span>
              )}
            </div>
          </div>

          <div className="mb-5 flex flex-wrap items-center gap-2">
            <FrameworkChip label="All controls" active={frameworkFilter === ""} onClick={() => setParams({ framework: "" })} />
            {(data.frameworks ?? [])
              .filter((fw) => fw.total - fw.out_of_scope > 0)
              .map((fw) => (
                <FrameworkChip
                  key={fw.framework}
                  label={fw.framework}
                  detail={`${fw.failing} failing · ${fw.passing} passing · ${fw.not_assessed + fw.partial} not assessed`}
                  title={`${FRAMEWORK_GLOSSARY[fw.framework] ?? ""} Coverage of the ${fw.total - fw.out_of_scope} controls tagged ${fw.framework} that apply here, not a compliance score.`}
                  active={frameworkFilter === fw.framework}
                  onClick={() => setParams({ framework: frameworkFilter === fw.framework ? "" : fw.framework })}
                />
              ))}
            <input
              type="text"
              value={qInput}
              onChange={(e) => setQInput(e.target.value)}
              placeholder="Filter by control name or ID…"
              className="h-8 min-w-[200px] flex-1 rounded border border-border-subtle bg-surface px-2.5 text-[12px] text-text placeholder:text-text-3"
              aria-label="Filter controls by name or ID"
            />
          </div>

          {visible.length === 0 && <Empty message="No controls match the current filters." />}

          {failing.length > 0 && (
            <Section title="Failing — fix these first" count={failing.length} testId="failing-section"
              note="Ranked by the worst severity the failing checks' findings were graded at, then by how many resources fail.">
              {failing.map((c) => (
                <FailingRow key={c.control.id} status={c} clusters={clustersByCheck} />
              ))}
            </Section>
          )}

          {unassessed.length > 0 && (
            <Section title="Can't be assessed yet" count={unassessed.length} testId="unassessed-section"
              note="No open finding, but nothing can vouch for a pass. Each row says why and what unblocks it.">
              {unassessed.map((c) => (
                <UnassessedRow key={c.control.id} status={c} clouds={data.clouds} />
              ))}
            </Section>
          )}

          {passing.length > 0 && (
            <Section title="Passing" count={passing.length} testId="passing-section" collapsed>
              {passing.map((c) => (
                <PlainRow key={c.control.id} status={c}
                  detail={`No open finding on ${c.control.check_ids.join(", ")}, and every check read the live estate.`} />
              ))}
            </Section>
          )}

          {outOfScope.length > 0 && (
            <Section title="Out of scope" count={outOfScope.length} testId="out-of-scope-section" collapsed
              note="These controls read clouds with no connector and no inventory. Connect one to assess them.">
              {outOfScope.map((c) => (
                <PlainRow key={c.control.id} status={c} detail={`Checks: ${c.control.check_ids.join(", ")}`} />
              ))}
            </Section>
          )}
        </>
      )}
      <ComplianceRequirements />
    </div>
  );
}

// ScopeSummary says which clouds are assessed, which are stale and why, and
// which clouds the catalogue covers that nothing here connects.
function ScopeSummary({ clouds, outOfScope }: { clouds: Cloud[]; outOfScope: ControlStatus[] }) {
  const missing = [...new Set(outOfScope.map((c) => providerOf(c.control.id) ?? "other"))].sort();
  return (
    <div className="mb-4 rounded-lg border border-border-subtle bg-surface px-4 py-3" data-testid="scope-summary">
      <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">What is assessed</div>
      <ul className="space-y-1.5">
        {clouds.map((c) => (
          <li key={c.provider} className="text-[12px] leading-snug" data-testid={`scope-${c.provider}`}>
            <span className="font-medium text-text">{cloudName(c.provider)}</span>
            <span className="text-text-3"> · {c.connectors} connector{c.connectors !== 1 ? "s" : ""}</span>
            {c.stale ? (
              <span className="text-amber" data-testid="stale-clouds">
                {" "}· stale: {staleCloudReason(c)}. A control on {cloudName(c.provider)} with no failing finding
                cannot pass until this syncs fully; a failing finding still fails it.{" "}
                <Link to="/settings" search={{ sub: "connectors" }} className="underline hover:text-teal">Open connectors →</Link>
              </span>
            ) : (
              <span className="text-emerald">
                {" "}· assessed{c.evidence_as_of ? `, evidence ${timeAgo(c.evidence_as_of)}` : ""}
              </span>
            )}
            {excludedRegionsText(c) && (
              <span className="text-amber" data-testid="excluded-regions">
                {" "}· coverage gap: {excludedRegionsText(c)}. Controls on {cloudName(c.provider)} evaluate over the
                regions that were read; a pass does not cover these.{" "}
                <Link to="/settings" search={{ sub: "connectors" }} className="underline hover:text-teal">Open connectors →</Link>
              </span>
            )}
          </li>
        ))}
        {missing.length > 0 && (
          <li className="text-[12px] leading-snug text-text-3" data-testid="scope-missing">
            Not connected: {missing.join(", ")} — {outOfScope.length} control{outOfScope.length !== 1 ? "s" : ""} out of scope, listed at the bottom.
          </li>
        )}
      </ul>
    </div>
  );
}

function FrameworkChip({ label, detail, title, active, onClick }: {
  label: string; detail?: string; title?: string; active: boolean; onClick: () => void;
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      aria-pressed={active}
      className={`flex h-8 items-center gap-2 rounded border px-2.5 transition-colors ${
        active ? "border-teal/40 bg-teal/10" : "border-border-subtle bg-surface hover:border-teal/30"
      }`}
    >
      <span className="text-[11px] font-medium text-text">{label}</span>
      {detail && <span className="text-[11px] tabular-nums text-text-3">{detail}</span>}
    </button>
  );
}

function Section({ title, count, note, testId, collapsed = false, children }: {
  title: string; count: number; note?: string; testId: string; collapsed?: boolean; children: React.ReactNode;
}) {
  const [open, setOpen] = useState(!collapsed);
  return (
    <section className="mb-6" data-testid={testId}>
      <button type="button" className="mb-1 flex items-center gap-2 text-left" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <ChevronRight className={`h-3 w-3 text-text-3 transition-transform ${open ? "rotate-90" : ""}`} />
        <h2 className="font-display text-sm text-text">{title}</h2>
        <span className="text-[11px] tabular-nums text-text-3">{count}</span>
      </button>
      {note && <p className="mb-2 ml-5 text-[11px] text-text-3">{note}</p>}
      {open && <div className="glass overflow-hidden rounded-lg">{children}</div>}
    </section>
  );
}

function ControlMeta({ c }: { c: ControlStatus }) {
  const provider = providerOf(c.control.id);
  return (
    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-text-3">
      {c.control.id}
      {provider && (
        <span className="rounded border border-border-subtle bg-surface-2 px-1 py-px font-sans text-[10px]">{provider}</span>
      )}
      {c.control.frameworks.map((fw) => (
        <span key={fw} className="rounded border border-border-subtle px-1 py-px font-sans text-[10px]" title={FRAMEWORK_GLOSSARY[fw]}>
          {fw}
        </span>
      ))}
    </div>
  );
}

function DeclaredNote({ c }: { c: ControlStatus }) {
  const declared = c.declared_checks ?? [];
  if (declared.length === 0) return null;
  return (
    <div
      className="mt-0.5 font-sans text-[10px] text-text-3"
      data-testid="declared-checks"
      title="An IaC finding: a repository's Terraform or manifests declare this misconfiguration. It is not live evidence and does not fail the control."
    >
      {declaredWithoutLiveEvidence(c) ? "declared in code; no live evidence" : "also declared in code"}:{" "}
      <span className="font-mono">{declared.join(", ")}</span>
    </div>
  );
}

// IntendedNote lists the resources a person marked intentionally out of the
// control's requirement: they do not fail it until the mark expires.
function IntendedNote({ c }: { c: ControlStatus }) {
  const [open, setOpen] = useState(false);
  const isAdmin = useIsAdmin();
  const revoke = useRevokeIntended();
  const exc = c.exceptions ?? [];
  if (exc.length === 0) return null;
  const soonest = exc.reduce((a, b) => (a.expires_at < b.expires_at ? a : b));
  return (
    <div className="mt-0.5 font-sans text-[10px] text-text-3" data-testid="intended-note">
      <button type="button" className="underline decoration-dotted hover:text-teal"
        onClick={(e) => { e.stopPropagation(); setOpen((v) => !v); }}>
        {exc.length} resource{exc.length !== 1 ? "s" : ""} intended
      </button>
      {", "}<ExpiryLabel expiresAt={soonest.expires_at} />
      {open && (
        <ul className="mt-1 space-y-1" onClick={(e) => e.stopPropagation()}>
          {exc.map((x: Exception) => (
            <li key={`${x.check_id} ${x.resource_id}`} className="flex flex-wrap items-center gap-2" data-testid="intended-exception">
              <span className="font-mono text-text-2">{x.resource_id}</span>
              <span className="font-mono">{x.check_id}</span>
              <span>“{x.reason}”{x.created_by ? ` · ${x.created_by}` : ""} · <ExpiryLabel expiresAt={x.expires_at} /></span>
              {isAdmin && (
                <button type="button" className="text-teal hover:underline" disabled={revoke.isPending}
                  onClick={() => revoke.mutate({ controlId: c.control.id, checkId: x.check_id, resourceId: x.resource_id })}>
                  Revoke
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function FailingRow({ status: c, clusters }: { status: ControlStatus; clusters: Map<string, FindingCluster> }) {
  const [open, setOpen] = useState(false);
  const worstSeverity = c.failing_checks.reduce<string>(
    (w, f) => ((SEVERITY_RANK[gradedMax(f)] ?? 0) > (SEVERITY_RANK[w] ?? 0) ? gradedMax(f) : w), "");
  return (
    <div className="border-b border-border-subtle/40 last:border-0">
      <div
        role="button"
        tabIndex={0}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setOpen((v) => !v);
          }
        }}
        className="flex cursor-pointer items-start justify-between gap-3 px-4 py-3 hover:bg-surface/50"
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <ChevronRight className={`h-3 w-3 shrink-0 text-text-3 transition-transform ${open ? "rotate-90" : ""}`} />
            <span className="text-sm text-text">{c.control.title}</span>
          </div>
          <ControlMeta c={c} />
          <DeclaredNote c={c} />
          <IntendedNote c={c} />
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 text-[11px] tabular-nums text-text-2">
          {worstSeverity && <SeverityBadge severity={worstSeverity} />}
          <span data-testid="failing-resources">{resourcesLabel(c.failing_resources)}</span>
          <span className="text-text-3">
            {c.failing_checks.length} failing check{c.failing_checks.length !== 1 ? "s" : ""}
          </span>
        </div>
      </div>
      {open && (
        <div className="space-y-2 bg-bg/40 px-4 py-3">
          {c.failing_checks.map((f) => (
            <FailingCheckCard key={f.check_id} controlId={c.control.id} check={f} cluster={clusters.get(f.check_id)} autoLoad={c.failing_checks.length === 1} />
          ))}
        </div>
      )}
    </div>
  );
}

// findingsLinkNote says how View findings differs from the resource count
// beside it: the list holds the check's live findings, one or more per
// resource, and an exception sets a resource aside from the control, not its
// findings from the list.
export function findingsLinkNote(f: Pick<FailingCheck, "intended">): string {
  return f.intended > 0
    ? `View findings lists every live finding of the check, one or more per resource, the ${f.intended} marked intended included`
    : "View findings lists every live finding of the check, one or more per resource";
}

// FailingCheckCard is one failing check of an expanded control. Its resource
// list is one read per check (about 0.8s each), so a control with many checks
// (privilege escalation has 23) fired them all at once and queued them behind
// the ClickHouse slots for 4s. Only a single-check control loads its list on
// expand; otherwise each check loads its own when asked.
function FailingCheckCard({ controlId, check: f, cluster: cl, autoLoad }: { controlId: string; check: FailingCheck; cluster?: FindingCluster; autoLoad: boolean }) {
  const [showResources, setShowResources] = useState(autoLoad);
  const title = f.title || cl?.title || f.check_id;
  const fix = f.remediation || (cl && !cl.remediation_differs ? cl.remediation : "") || "";
  return (
    <div className="rounded-lg border border-border-subtle bg-surface px-3 py-2.5" data-testid="failing-check">
      <div className="flex flex-wrap items-start gap-3">
        {cl && (cl.max_score_known ? <ScoreBadge score={cl.max_score} band={cl.worst_band} /> : <span>Score unknown</span>)}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-text">{title}</span>
            {cl?.known_exploited && <KevBadge />}
            {gradedMax(f) && <SeverityBadge severity={gradedMax(f)} />}
            <span className="font-mono text-[11px] text-text-3">{f.check_id}</span>
          </div>
          <div className="mt-1 text-[11px] text-text-3">
            fails on {resourcesLabel(f.resources)}
            {f.intended > 0 && <>, {f.intended} more marked intended</>}
          </div>
          <div className="mt-0.5 text-[11px] text-text-3" data-testid="findings-link-note">{findingsLinkNote(f)}</div>
          <div className="mt-0.5 text-[11px] text-text-3" data-testid="graded-findings">
            {gradedLabel(f)}
            {f.catalog_severity && <span> · catalog severity {f.catalog_severity}</span>}
          </div>
          {fix && (
            <div className="mt-1.5 text-[11px]">
              <span className="text-text-3">Fix: </span>
              <span className="text-text-2">{fix}</span>
            </div>
          )}
          {showResources ? (
            <CheckResources controlId={controlId} checkId={f.check_id} />
          ) : (
            <button type="button" className="mt-1.5 text-[11px] text-teal hover:underline" onClick={() => setShowResources(true)}>
              Show failing resources
            </button>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Link
            to="/investigate/findings"
            search={findingsListSearch({ checks: f.check_id, live: true })}
            title={findingsLinkNote(f)}
            className="rounded border border-teal/30 bg-teal/10 px-2 py-1 text-[11px] text-teal hover:bg-teal/20"
          >
            View findings →
          </Link>
          <button
            type="button"
            className="inline-flex items-center gap-1.5 rounded border border-teal/30 bg-teal/10 px-2 py-1 text-[11px] text-teal hover:bg-teal/20"
            onClick={() => {
              const facts = [`Check: ${f.check_id}`, resourcesLabel(f.resources)];
              facts.push(`Graded: ${gradedLabel(f)}`);
              if (f.catalog_severity) facts.push(`Catalog severity (the check's default, not a grade): ${f.catalog_severity}`);
              if (fix) facts.push(`Fix hint: ${fix.split(/\.\s/)[0]}`);
              openAssistant({ subject: `Compliance control: ${title}`, facts, question: "What is the risk and recommended remediation path?" });
            }}
          >
            <Sparkles className="h-3 w-3" />
            Ask AI
          </button>
        </div>
      </div>
    </div>
  );
}

// unassessedReason says why a control with no failing finding cannot pass, in
// terms of what would unblock it. It is chosen from the checks' own reasons
// (unassessed_checks[].reason): a stale cloud is named only when a check is
// held back by it, never because the control's cloud happens to be stale.
function unassessedReason(c: ControlStatus, clouds: Cloud[]): { why: string; stale: boolean } {
  const gaps = c.unassessed_checks ?? [];
  const reasons = new Set(gaps.map((u) => u.reason));
  const parts: string[] = [];
  const staleProviders = new Set(gaps.filter((u) => u.reason === "stale_cloud").map((u) => u.cloud));
  const stale = clouds.filter((cl) => cl.stale && staleProviders.has(cl.provider));
  if (stale.length > 0) {
    parts.push(`${stale.map((cl) => cloudName(cl.provider)).join(", ")} evidence is stale — see What is assessed above for connector details`);
  } else if (staleProviders.size > 0) {
    parts.push(`${[...staleProviders].map(cloudName).join(", ")} evidence is stale`);
  }
  if (reasons.has("missing_evidence")) {
    parts.push("some resources lack the evidence a check reads (named below): the collector did not read it, or the resource no longer exists");
  }
  if (reasons.has("no_assets")) parts.push("a check found no live resource it grades");
  if (reasons.has("unread_regions")) parts.push("a check grades only resources in regions the connector does not read (named below)");
  if (reasons.has("unknown_check")) parts.push("nothing evaluates a check");
  if (parts.length === 0) {
    return { stale: false, why: c.state === "partial"
      ? "Only some of its checks could read the live estate; the rest found no resource they grade, or the evidence they read was never collected."
      : "None of its checks found a live resource they grade, or the evidence they read was never collected. If you run these resources, check the connector's permissions." };
  }
  const body = parts.join("; ");
  const why = c.state === "partial"
    ? `Only some of its checks could read the live estate: ${body}.`
    : `${body.charAt(0).toUpperCase()}${body.slice(1)}.`;
  return { stale: staleProviders.size > 0, why };
}

// gapLine says, for one check, what is missing and what unblocks it.
function gapLine(u: ControlStatus["unassessed_checks"][number]): string {
  const what = u.resource_type || "resource";
  const cloud = cloudName(u.cloud || "");
  switch (u.reason) {
    case "stale_cloud":
      return `${u.check_id}: read ${cloud}, but its evidence is stale (above).`;
    case "no_assets":
      return `${u.check_id}: no ${what} in the ${cloud} inventory. If you run them, the connector is not reading them: check its permissions for that service.`;
    case "unread_regions": {
      const ids = u.asset_ids ?? [];
      const more = u.assets > ids.length ? ` and ${u.assets - ids.length} more` : "";
      const named = ids.length > 0 ? `: ${ids.join(", ")}${more}` : "";
      return `${u.check_id}: every ${what} it grades is in ${(u.regions ?? []).join(", ") || "a region"}, which the connector does not read${named}. Read the region to assess it.`;
    }
    case "missing_evidence": {
      const ids = u.asset_ids ?? [];
      const more = u.assets > ids.length ? ` and ${u.assets - ids.length} more` : "";
      const named = ids.length > 0 ? `: ${ids.join(", ")}${more}` : "";
      const count = u.assets > 0 ? `${u.assets} ${what}` : `some ${what}`;
      return `${u.check_id}: ${count} lack ${u.evidence_keys.join(", ")}${named}. The collector did not read it: check the connector can, or whether the resource still exists.`;
    }
    default:
      return `${u.check_id}: nothing evaluates this check.`;
  }
}

function UnassessedRow({ status: c, clouds }: { status: ControlStatus; clouds: Cloud[] }) {
  const { why, stale } = unassessedReason(c, clouds);
  const gaps = c.unassessed_checks ?? [];
  return (
    <div className="border-b border-border-subtle/40 px-4 py-3 last:border-0">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <span className="text-sm text-text-2">{c.control.title}</span>
          <ControlMeta c={c} />
          <DeclaredNote c={c} />
          <IntendedNote c={c} />
          <p className="mt-1 text-[11px] leading-snug text-text-3" data-testid="unassessed-reason">
            {why}{" "}
            {stale && <Link to="/settings" search={{ sub: "connectors" }} className="text-teal hover:underline">Open connectors →</Link>}
          </p>
          {gaps.length > 0 && (
            <ul className="mt-1 space-y-0.5 text-[11px] text-text-3" data-testid="unassessed-gaps">
              {gaps.map((u) => <li key={u.check_id}>{gapLine(u)}</li>)}
            </ul>
          )}
        </div>
        <span className={`shrink-0 text-[11px] ${c.state === "partial" ? "text-amber" : "text-text-3"}`}>
          {c.state === "partial" ? "partially assessed" : "not assessed"}
        </span>
      </div>
    </div>
  );
}

function PlainRow({ status: c, detail }: { status: ControlStatus; detail: string }) {
  return (
    <div className="border-b border-border-subtle/40 px-4 py-3 last:border-0">
      <span className="text-sm text-text-2">{c.control.title}</span>
      <ControlMeta c={c} />
      <DeclaredNote c={c} />
      <IntendedNote c={c} />
      <p className="mt-1 text-[11px] leading-snug text-text-3">{detail}</p>
    </div>
  );
}
