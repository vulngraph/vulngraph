import { useState } from "react";
import { ChevronRight } from "lucide-react";
import { complianceExportURL, useComplianceFrameworkPages, useComplianceFrameworks, useMe } from "../lib/queries";
import type { ComplianceRequirement } from "../lib/api";
import { Empty, ErrorNote, Loading } from "../components/ui";
import { excludedRegionsText, staleCloudReason } from "../lib/cloudEvidence";

type State = ComplianceRequirement["state"];

const STATE_STYLE: Record<State, string> = {
  passing: "border-teal/30 bg-teal/10 text-teal",
  failing: "border-red/30 bg-red/10 text-red",
  unknown: "border-amber/30 bg-amber/10 text-amber",
  manual: "border-border-subtle text-text-3",
};

// STATE_HELP says what each state claims. Unknown is never a pass: some
// mapped check could not read its evidence, or a mapped control has no check.
const STATE_HELP: Record<State, string> = {
  passing: "every mapped control is checked and nothing fails",
  failing: "a mapped check has an open live finding",
  unknown: "no finding, but the evidence is incomplete — not a pass",
  manual: "no automated mapping; needs human evidence",
};

function StateBadge({ state }: { state: State }) {
  return (
    <span className={`rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase ${STATE_STYLE[state]}`} title={STATE_HELP[state]}>
      {state}
    </span>
  );
}

// evidenceNote explains, in one line, why a requirement has its state.
function evidenceNote(r: ComplianceRequirement): string {
  if (r.state === "manual") return STATE_HELP.manual;
  const parts: string[] = [];
  if (r.failing_checks.length) parts.push(`${r.failing_checks.length} failing check${r.failing_checks.length > 1 ? "s" : ""}`);
  if (r.unevaluated_checks.length) parts.push(`${r.unevaluated_checks.length} check${r.unevaluated_checks.length > 1 ? "s" : ""} missing evidence`);
  if (r.gaps.length) parts.push(`${r.gaps.length} control${r.gaps.length > 1 ? "s" : ""} without full checks`);
  if (r.evidence_gaps.length)
    parts.push(`${r.evidence_gaps.length} control${r.evidence_gaps.length > 1 ? "s" : ""} on stale or missing cloud evidence`);
  const declared = r.declared_checks ?? [];
  if (declared.length) parts.push(`${declared.length} check${declared.length > 1 ? "s" : ""} declared in code`);
  if (!parts.length && r.check_ids.length === 0) parts.push("no in-scope controls");
  if (!parts.length) parts.push(`${r.check_ids.length} check${r.check_ids.length > 1 ? "s" : ""} evaluated`);
  parts.push(`evidence as of ${asOf(r.evidence_as_of)}`);
  return parts.join(" · ");
}

// splitDeclared sorts a requirement's IaC-declared checks by whether live
// evidence stands beside them. A check with no live result is one on an
// out-of-scope control (absent from check_ids) or one that could not read its
// evidence (unevaluated); any other declared check was graded live, so it is
// only "also declared in code".
function splitDeclared(r: ComplianceRequirement): { noLive: string[]; also: string[] } {
  const noLive: string[] = [];
  const also: string[] = [];
  for (const id of r.declared_checks ?? []) {
    if (!r.check_ids.includes(id) || r.unevaluated_checks.includes(id)) noLive.push(id);
    else also.push(id);
  }
  return { noLive, also };
}

const DECLARED_TITLE =
  "An IaC finding: a repository's Terraform or manifests declare this misconfiguration. It is not live evidence and does not fail the requirement.";

function asOf(t: string | null): string {
  return t ? new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "unknown";
}

// ComplianceRequirements is the requirement-level view (ADR 093). It opens
// collapsed, with each framework's counts; expanding it reads the picked
// framework a page at a time, failing first, so the Posture page loads without
// it. Each requirement shows its state and the evidence behind it, and the
// auditor CSV is a link.
export function ComplianceRequirements() {
  const list = useComplianceFrameworks();
  const me = useMe();
  const [open, setOpen] = useState(false);
  const [picked, setPicked] = useState<string | undefined>();
  const frameworks = list.data?.frameworks ?? [];
  const selected = picked ?? frameworks[0]?.id;
  const pages = useComplianceFrameworkPages(selected, open);
  const canExport = me.data?.role === "admin" || me.data?.role === "analyst";
  const first = pages.data?.pages[0];
  const requirements = (pages.data?.pages ?? []).flatMap((p) => p.requirements);

  return (
    <section className="mt-10" aria-label="Framework requirements">
      <button
        type="button"
        className="mb-1 flex items-center gap-2 text-left"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <ChevronRight className={`h-3.5 w-3.5 text-text-3 transition-transform ${open ? "rotate-90" : ""}`} />
        <h2 className="font-display text-lg text-text">Framework requirements</h2>
      </button>
      <p className="mb-3 text-xs text-text-3">
        Requirements of NIST 800-53 and of any frameworks added with FRAMEWORKS_DIR, each mapped to benchmark controls and the
        checks behind them. Unknown is never counted as passing. Intended exceptions apply to the controls above, not here.
      </p>
      {list.isLoading && <Loading />}
      {list.isError && <ErrorNote message={(list.error as Error).message} />}
      {list.data && frameworks.length === 0 && <Empty message="No frameworks mapped." />}
      {!open && frameworks.length > 0 && (
        <ul className="mb-2 space-y-1 text-[12px]" data-testid="requirements-summary">
          {frameworks.map((fw) => (
            <li key={fw.id} className="tabular-nums text-text-2">
              <span className="font-medium text-text">{fw.name}</span> <span className="text-text-3">{fw.version}</span>
              {": "}
              <span className="text-red">{fw.failing} failing</span> · {fw.unknown} unknown · {fw.passing} passing · {fw.manual} manual
              <span className="text-text-3"> of {fw.total} requirements</span>
            </li>
          ))}
        </ul>
      )}
      {open && frameworks.length > 0 && (
        <div className="mb-4 flex flex-wrap gap-2" role="tablist">
          {frameworks.map((fw) => (
            <button
              key={fw.id}
              role="tab"
              aria-selected={fw.id === selected}
              onClick={() => setPicked(fw.id)}
              className={`rounded-lg border px-3 py-2 text-left text-xs ${
                fw.id === selected ? "border-teal bg-teal/10 text-text" : "border-border-subtle bg-surface text-text-2 hover:border-teal/50"
              }`}
            >
              <div className="font-medium">
                {fw.name} <span className="text-text-3">{fw.version}</span>
              </div>
              <div className="mt-0.5 tabular-nums text-[11px] text-text-3">
                {fw.failing} failing · {fw.unknown} unknown · {fw.passing} passing · {fw.manual} manual
              </div>
              <div className="mt-0.5 text-[11px] text-text-3">Mapping: {fw.source}</div>
            </button>
          ))}
        </div>
      )}
      {open && pages.isLoading && selected && <Loading />}
      {open && pages.isError && <ErrorNote message={(pages.error as Error).message} />}
      {open && first && (
        <div className="rounded-lg border border-border-subtle bg-surface">
          <div className="flex flex-wrap items-center gap-2 border-b border-border-subtle px-4 py-2 text-[11px] text-text-3">
            <span>Failing first · showing {requirements.length} of {first.total}</span>
            {canExport && (
              <a href={complianceExportURL(first.id)} download className="ml-auto text-teal underline decoration-dotted">
                Export CSV for auditors
              </a>
            )}
          </div>
          {first.clouds.length > 0 && (
            <div className="flex flex-wrap gap-3 border-b border-border-subtle px-4 py-2 text-[11px] text-text-3" aria-label="Cloud evidence">
              {first.clouds.map((c) => (
                <span key={c.provider} className={c.stale ? "text-amber" : undefined}>
                  {c.provider}: {c.stale ? `stale (${staleCloudReason(c)})` : "fresh"} · as of {asOf(c.evidence_as_of)}
                  {excludedRegionsText(c) && <span className="text-amber"> · {excludedRegionsText(c)}</span>}
                </span>
              ))}
            </div>
          )}
          <ul className="divide-y divide-border-subtle">
            {requirements.map((r) => (
              <li key={r.id} className="flex items-start gap-3 px-4 py-2 text-xs">
                <span className="w-28 shrink-0 font-mono text-text-2">{r.id}</span>
                <span className="flex-1">
                  <span className="text-text">{r.title}</span>
                  <span className="block text-[11px] text-text-3">{evidenceNote(r)}</span>
                  {r.partial_mapping && <span className="block text-[11px] text-amber">{r.partial_mapping}</span>}
                  {r.failing_checks.length > 0 && (
                    <span className="block font-mono text-[11px] text-red">{r.failing_checks.join(", ")}</span>
                  )}
                  {/* IaC findings: what code declares, never a failure. */}
                  {splitDeclared(r).noLive.length > 0 && (
                    <span className="block text-[11px] text-text-3" title={DECLARED_TITLE}>
                      declared in code; no live evidence: <span className="font-mono">{splitDeclared(r).noLive.join(", ")}</span>
                    </span>
                  )}
                  {splitDeclared(r).also.length > 0 && (
                    <span className="block text-[11px] text-text-3" title={DECLARED_TITLE}>
                      also declared in code: <span className="font-mono">{splitDeclared(r).also.join(", ")}</span>
                    </span>
                  )}
                </span>
                <StateBadge state={r.state} />
              </li>
            ))}
          </ul>
          {pages.hasNextPage && (
            <div className="border-t border-border-subtle px-4 py-2">
              <button
                type="button"
                className="text-[11px] text-teal hover:underline disabled:opacity-50"
                disabled={pages.isFetchingNextPage}
                onClick={() => void pages.fetchNextPage()}
              >
                {pages.isFetchingNextPage ? "Loading…" : "Load more"}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
