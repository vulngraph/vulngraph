import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { ShieldCheck } from "lucide-react";
import {
  useAssetLocations, useBelief, useEscalationPaths, useFinding, useFindingCodeFix, useIsAdmin, useNotes,
} from "../lib/queries";
import { canAssumeText, detectionRows, emptyBlastText, escalationAnswers, regionRows } from "../lib/findingSignals";
import { BackLink, Card, DetailSkeleton, ErrorNote, KevBadge, ScoreBadge, SeverityBadge } from "../components/ui";
import { MustFixBadge } from "../components/MustFixBadge";
import { BeliefPanel } from "../components/BeliefPanel";
import { WhereCard } from "../components/WhereCard";
import { HowDecided } from "../components/HowDecided";
import { GraphView } from "../components/GraphView";
import { ReasoningTrace } from "../components/ReasoningTrace";
import {
  askAIAboutFinding, ResolveControl, SafeToFixSection, ScoreFactors, SuppressControl,
  ExposureEvidence,
} from "../components/FindingDetailPanel";
import { Notes } from "../components/Notes";
import { ownerDisplay } from "../components/Ownership";
import { CodeFixLinks } from "../components/CodeFixLinks";
import { PackageInstallSummary } from "../components/InstalledIn";
import { isPackageId } from "../lib/locations";
import { openVerify } from "../lib/verify";
import { bandLabel, scoreToBand, shortenId } from "../lib/format";
import { assetTypeLabel, sourceLabel } from "../lib/labels";
import type { FindingContext } from "../lib/api";
import { GraphRetrying } from "../components/GraphRetrying";
import { FixLocationLine } from "../components/SafetyBadge";
import { ContinueWithAgent } from "../components/ContinueWithAgent";
import { InlineTeachCard } from "../components/InlineTeachCard";

export function FindingDetail() {
  const { id } = useParams({ from: "/investigate/findings/$id" });
  const navigate = useNavigate();
  const q = useFinding(id);
  useFindingCodeFix(id);
  useNotes("finding", id);
  const isAdmin = useIsAdmin();

  // Hooks must be called unconditionally — before any early return.
  const resourceId = q.data?.resource_id ?? undefined;
  const escalation = useEscalationPaths(resourceId);
  const belief = useBelief(id);
  const isPackage = !!resourceId && (q.data?.resource_type === "package" || isPackageId(resourceId));
  const isAccountResource = !!resourceId && ACCOUNT_RESOURCE_TYPES.has(q.data?.resource_type ?? "");
  // Same key as PackageInstallSummary's read, so this shares its request.
  const locations = useAssetLocations(resourceId ?? "", isPackage);

  if (q.isLoading) return (
    <div>
      <BackLink to="/investigate/findings" label="Findings" />
      <DetailSkeleton />
    </div>
  );
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  if (!q.data) return null;

  const f = q.data;
  // Blast graph data is embedded in the finding context response — no second API call needed.
  const blastAssets = f.blast.graph_assets ?? [];
  // max_score on the blast assets is the finding rollup; unread, it is not a 0.
  const blastRiskKnown = f.blast.risk_known === true;
  const blastEdges = f.blast.graph_edges ?? [];
  const caveats = repeatedCoverage(f);
  const fixLocation = f.impact?.fix_location;
  const hasFixLocation = fixLocation?.kind === "cloud_console" || (fixLocation?.kind === "source_repo" && !!fixLocation.repo);
  const graphTarget = graphTargetForFinding(f, isPackage, isAccountResource, locations.data?.images, blastAssets);

  return (
    <div>
      <BackLink to="/investigate/findings" label="Findings" />

      {/* Header — title and actions */}
      <div className="mb-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 className="min-w-0 flex-1 basis-64 break-words font-display text-xl text-text">{f.title}</h1>
        </div>
        <div className="mt-1 text-[11px] text-text-3 wrap-anywhere">{sourceLabel(f.source)} · {f.check_id ?? f.type}</div>
        {f.resolved_at && <p className="text-[12px] text-text-2">Resolved {new Date(f.resolved_at).toLocaleDateString()}</p>}
        {f.suppression_known === false ? <p className="text-[12px] text-text-2">suppression status unavailable</p> : f.is_suppressed && <p className="text-[12px] text-text-2">{f.suppression_expires_at ? `suppressed until ${new Date(f.suppression_expires_at).toLocaleDateString()}` : "suppressed"}</p>}
        {/* Verdict — severity, KEV, must-fix class at a glance */}
        <div className="mb-4" data-testid="verdict">
          <div className="flex flex-wrap items-center gap-2">
            <ScoreBadge score={f.score} band={f.score_band} />
            <SeverityBadge severity={f.severity} />
            {f.known_exploited && <KevBadge />}
            <MustFixBadge cls={f.must_fix_class} state={f.enrichment_state} access={f.exposure?.public_access} />
            <ExposureEvidence exposure={f.exposure} />
            <GraphRetrying state={escalation} />
            {f.resource_id && !escalation.isLoading && escalation.data && (
              escalation.data.chains > 0 ? (
                <Pill
                  label={`${escalation.data.chains}${escalation.data.truncated ? "+" : ""} assumable high-risk role${escalation.data.chains !== 1 ? "s" : ""}`}
                  className="border-orange/30 bg-orange/10 text-orange"
                />
              ) : escalationAnswers(f.resource_type, f.resource_id) ? (
                <Pill label="No assumable high-risk roles found" className="border-emerald/30 bg-emerald/10 text-emerald" />
              ) : null
            )}
            {belief.data && (
              <span className="flex items-center gap-1 text-[11px] text-text-3">
                true severity <SeverityBadge severity={belief.data.severity} />
              </span>
            )}
          </div>
          {f.blast.known === false && <p className="mt-1 text-[12px] text-amber">{(f.blast.count ?? 0) > 0 ? `${f.blast.count} reachable observed · blast radius unmeasured` : "Blast radius unmeasured"}</p>}
          {f.must_fix_reason && <details className="mt-1 text-[12px]"><summary className="cursor-pointer text-text-3">Urgency details</summary><p className="leading-relaxed text-text-2 wrap-anywhere">{f.must_fix_reason}</p></details>}
        </div>

      </div>

      <section aria-label="Action Plan" className="mb-3 rounded-lg border border-teal/20 bg-surface p-3">
        <h2 className="mb-1 font-display text-sm text-text">Action Plan</h2>
        {hasFixLocation && <FixLocationLine fix={fixLocation} className="mb-1" />}
        {f.code_links_known && f.code_links?.filter((l) => l.source === "iac" && l.file && l.repo === f.impact?.fix_location?.repo).map((l) => <p key={l.finding_id} className="text-[11px] text-text-3">Linked IaC finding: <span className="font-mono text-text-2">{l.repo}/{l.file}{l.line ? `:${l.line}` : ""}</span>{l.resolved ? " (resolved)" : ""}</p>)}
        {f.remediation && <p className="text-[12px] text-text-2 wrap-anywhere">{f.remediation}</p>}
        {!f.remediation && !hasFixLocation && <p className="text-[12px] text-text-3">{f.where?.fix.text || "Fix guidance not available."}</p>}
          <div className="mt-2 flex flex-wrap items-center gap-2">
            {f.resource_id && (
              <button
                onClick={() => openVerify(f)}
                title="Confirm or refute this finding against the live cloud state — read-only, agent-driven"
                className="flex items-center gap-1 rounded-lg border border-sky/40 bg-sky/10 px-3 py-1.5 text-[11px] font-medium text-sky transition-colors hover:bg-sky/20"
              >
                <ShieldCheck className="h-3.5 w-3.5" /> Verify live →
              </button>
            )}
            <button
              onClick={() => askAIAboutFinding(f)}
              className="rounded-lg border border-teal/30 bg-teal/10 px-3 py-1.5 text-[11px] font-medium text-teal transition-colors hover:bg-teal/20"
            >
              Ask AI →
            </button>
            <ContinueWithAgent key={f.id} findingId={f.id} />
            {graphTarget ? (
              <Link
                to="/investigate/graph"
                search={{ q: `MATCH (a {id: ${JSON.stringify(graphTarget.seed)}}) OPTIONAL MATCH (a)-[r]-(b) RETURN a, r, b LIMIT 50`, autorun: 1 }}
                className="rounded-lg border border-border-subtle px-3 py-1.5 text-[11px] text-teal hover:underline"
              >
                {graphTarget.label}
              </Link>
            ) : isAccountResource && f.resource_id ? (
              <Link
                to="/investigate/assets"
                search={{ account_id: [f.resource_id] }}
                className="rounded-lg border border-border-subtle px-3 py-1.5 text-[11px] text-teal hover:underline"
              >
                View account assets →
              </Link>
            ) : isPackage && f.resource_id && (
              <Link
                to="/investigate/assets/$id"
                params={{ id: f.resource_id }}
                className="rounded-lg border border-border-subtle px-3 py-1.5 text-[11px] text-teal hover:underline"
              >
                View package locations →
              </Link>
            )}
          </div>
          {isAdmin && <details className="mt-2">
            <summary className="cursor-pointer text-[11px] text-text-3">Manage</summary>
            <div className="mt-2 flex flex-wrap gap-2">
              <SuppressControl finding={f} />
              <ResolveControl finding={f} />
            </div>
          </details>}
          <InlineTeachCard key={f.id} finding={f} isAdmin={isAdmin} />
      </section>

      {caveats.length > 0 && <details className="mb-3 rounded-lg border border-amber/30 bg-amber/5 px-3 py-2"><summary className="cursor-pointer text-xs text-amber">Coverage &amp; assumptions ({caveats.length})</summary><ul className="mt-2 space-y-1 text-xs text-text-2">{caveats.map((c) => <li key={c}>{c}</li>)}</ul></details>}

      {/* Where first: what is affected, where it is, whether it runs, what it
          reaches and where it came from, before any verdict. */}
      <WhereCard finding={f} className="mb-3" anchors isAdmin={isAdmin} sharedCaveats={caveats} />

      {/* Score factors — why the score is what it is. Shared with the
          slide-over panel so both surfaces justify the score identically. */}
      <ScoreFactors finding={f} className="mb-4" />

      {/* How it was decided: the true-severity belief with its evidence, the
          risk story and the decision trace, collapsed below the facts. */}
      <HowDecided className="mb-4">
        <BeliefPanel belief={belief.data} />
        {f.narrative && (
          <div className="rounded-lg border border-teal/30 bg-teal/5 p-3">
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-teal">Risk story</div>
            <p className="text-[13px] leading-relaxed text-text-1 wrap-anywhere">{f.narrative}</p>
          </div>
        )}
        {f.reasoning && (
          <Card>
            <SectionTitle>Decision trace</SectionTitle>
            <ReasoningTrace reasoning={f.reasoning} liveBlast={f.blast} />
          </Card>
        )}
      </HowDecided>

      {/* Detection — the scanner-native "what & where": matched URL, evidence, refs.
          The single most useful context for a scan finding, so it leads. */}
      {(f.matched_url || f.evidence || f.references) && (
        <div className="mb-4 rounded-lg border border-border-subtle bg-surface p-3">
          <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">Detection</div>
          <dl className="space-y-2 text-xs">
            {f.matched_url && (
              <div>
                <dt className="mb-0.5 text-[11px] uppercase tracking-wide text-text-3">Matched at</dt>
                <dd>
                  <a
                    href={f.matched_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="break-all font-mono text-[11px] text-teal hover:underline"
                  >
                    {f.matched_url}
                  </a>
                </dd>
              </div>
            )}
            {f.evidence && (
              <div>
                <dt className="mb-0.5 text-[11px] uppercase tracking-wide text-text-3">Evidence</dt>
                <dd className="break-all rounded bg-surface-2 px-2 py-1 font-mono text-[11px] text-text-2">{f.evidence}</dd>
              </div>
            )}
            {f.references && (
              <div>
                <dt className="mb-0.5 text-[11px] uppercase tracking-wide text-text-3">References</dt>
                <dd className="space-y-0.5">
                  {f.references.split("\n").filter(Boolean).map((ref, i) => (
                    <a
                      key={i}
                      href={ref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="block break-all text-[11px] text-teal hover:underline"
                    >
                      {ref}
                    </a>
                  ))}
                </dd>
              </div>
            )}
          </dl>
        </div>
      )}

      {/* The full fix, when it says more than the Where card's one line */}
      {f.remediation && f.remediation.trim() !== f.where?.fix.text && (
        <div id="fix" className="mb-4 rounded-lg border border-teal/20 bg-teal/5 px-3 py-2.5">
          <span className="text-[11px] uppercase tracking-wide text-teal">Fix: </span>
          <span className="text-[12px] text-text-2 wrap-anywhere">{f.remediation}</span>
        </div>
      )}

      {/* Safe to fix — how risky the fix is, what to look for, and where to apply
          it. Pairs with "Why score" above; shared with the slide-over panel. */}
      <SafeToFixSection finding={f} className="mb-4" />

      {f.resource_id && (f.resource_type === "package" || isPackageId(f.resource_id)) && (
        <PackageInstallSummary packageId={f.resource_id} />
      )}

      <CodeFixLinks findingId={f.id} />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {/* Finding provenance */}
        <Card>
          <SectionTitle>Affected resource</SectionTitle>
          <dl className="space-y-1.5 text-xs">
            {f.resource_id ? (
              <div className="flex justify-between gap-4">
                <dt className="shrink-0 text-text-3">Resource</dt>
                <dd className="min-w-0 truncate text-right font-mono text-[11px]" title={f.resource_id}>
                  <Link to="/investigate/assets/$id" params={{ id: f.resource_id }} className="text-teal hover:underline">
                    {cleanResourceId(f.resource_id)}
                  </Link>
                </dd>
              </div>
            ) : (
              <Row label="Resource" value="—" />
            )}
            {f.resource_id && f.resource_id !== cleanResourceId(f.resource_id) && (
              <div className="flex justify-between gap-4">
                <dt className="text-text-3">Full ID</dt>
                <dd className="max-w-xs truncate font-mono text-[11px] text-text-3" title={f.resource_id}>{f.resource_id}</dd>
              </div>
            )}
            <Row label="Type" value={f.resource_type ? assetTypeLabel(f.resource_type) : f.type} />
            {f.resource_name && <Row label="Name" value={f.resource_name} />}
            {regionRows(f.region, f.provenance.region).map((r) => <Row key={r.label} label={r.label} value={r.value} />)}
            {detectionRows(f, (d) => d.toLocaleString()).map((r) => <Row key={r.label} label={r.label} value={r.value} />)}
          </dl>
        </Card>

        {/* Provenance — skip empty fields */}
        <Card>
          <SectionTitle>Origin</SectionTitle>
          <dl className="space-y-1.5 text-xs">
            {f.provenance.connector ? (
              <Row label="Connector" value={sourceLabel(f.provenance.connector)} />
            ) : f.source && (
              <Row label="Source" value={sourceLabel(f.source)} />
            )}
            {f.provenance.account_id && <Row label="Account" value={f.provenance.account_id} mono />}
            {/* Owner/environment as routed (ADR 089) — the values alerts and the
                list filters use, with the tier that named the owner. */}
            <Row label="Owner" value={routedOwner(f)} />
            {f.environment && <Row label="Environment" value={f.environment} />}
            {f.provenance.age_bucket && <Row label="Age" value={f.provenance.age_bucket} />}
            {f.provenance.source_candidates_known === false && <Row label="Repo" value="Deployment lineage not read" />}
            {f.provenance.source_repo && (
              <Row
                label="Repo"
                value={`${f.provenance.source_repo} (${f.provenance.source_confidence ? `${f.provenance.source_confidence} confidence` : "confidence not recorded"})`}
              />
            )}
            {/* Blast summary — what can this reach? */}
            {(f.blast.count ?? 0) > 0 && (
              <div className="mt-2 border-t border-border-subtle pt-2">
                <div className="mb-1 text-[11px] uppercase tracking-wide text-text-3">Can reach</div>
                {f.blast.by_type && Object.entries(f.blast.by_type).map(([type, count]) => (
                  <div key={type} className="flex justify-between text-[11px]">
                    <span className="text-text-3">{assetTypeLabel(type)}</span>
                    <span className="tabular-nums text-text-2">{count}</span>
                  </div>
                ))}
                {canAssumeText(f.blast) && (
                  <div className="mt-1 text-[11px] text-amber">{canAssumeText(f.blast)}</div>
                )}
              </div>
            )}
            {(f.blast.count ?? 0) === 0 && (() => {
              const empty = emptyBlastText({
                known: f.blast.known,
                unmeasuredReason: f.blast.unmeasured_reason,
                lowerBoundReason: f.blast.lower_bound ? f.blast.lower_bound_reason : undefined,
                dependents: f.impact?.dependents,
                dependentsKnown: f.impact?.dependents_known,
                dependentsLowerBound: f.impact?.dependents_lower_bound,
                installs: isPackage ? locations.data?.image_count : undefined,
              });
              if (f.blast.known === false && empty.text === "Blast radius unmeasured") return null;
              return (
                <div className="text-[11px] text-text-3 mt-1">
                  {empty.tone === "amber" ? (
                    <span className="text-amber" title="The blast-radius walk did not report a measurement — this is not evidence the resource is isolated.">
                      {shortCoverage(empty.text, caveats)}
                    </span>
                  ) : (
                    shortCoverage(empty.text, caveats)
                  )}
                </div>
              );
            })()}
          </dl>
        </Card>
      </div>

      {/* Description — collapsed by default if long, shown as proper paragraphs not raw markdown */}
      {f.description && (
        <details open className="mt-3 rounded-lg border border-border-subtle bg-surface">
          <summary className="cursor-pointer select-none px-3 py-2 text-[11px] text-text-2 hover:text-text">
            Background — what is this vulnerability?
          </summary>
          <div className="px-3 pb-3 pt-1">
            {f.description.split(/\n\n+/).map((para, i) => (
              <p key={i} className="mt-2 text-[11px] leading-relaxed text-text-2">
                {para.replace(/^#+\s*/, "").replace(/`([^`]+)`/g, "$1")}
              </p>
            ))}
          </div>
        </details>
      )}

      <Card className="mt-3">
        <SectionTitle>Notes</SectionTitle>
        <Notes subjectKind="finding" subjectId={f.id} />
      </Card>

      {/* Blast radius — what this finding can reach */}
      {(f.blast.count ?? 0) > 0 && (
        <div id="blast-radius" className="mt-4">
          <div className="mb-2 font-display text-sm text-text">
            Blast radius
            <span className="ml-2 text-[11px] text-text-3">
              {f.blast.lower_bound ? "at least " : ""}{f.blast.count} reachable{blastNote(f.blast, blastAssets)}
            </span>
          </div>
          {f.blast.lower_bound && (
            <p className="mb-2 text-[11px] text-amber">A lower bound: {shortCoverage(f.blast.lower_bound_reason ?? "", caveats)}</p>
          )}
          {/* When there are few assets, list them as clickable rows — clearer than a tiny graph */}
          {blastAssets.length > 0 && blastAssets.length <= 3 ? (
            <div className="space-y-1.5">
              {blastAssets.filter((a) => a.id !== f.resource_id).map((a) => (
                <button key={a.id}
                  onClick={() => navigate({ to: "/investigate/assets/$id", params: { id: a.id ?? "" } })}
                  className="flex w-full items-center gap-3 rounded-lg border border-border-subtle bg-surface px-3 py-2.5 text-left hover:border-teal/30 hover:bg-teal/5 transition-colors group">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text group-hover:text-teal transition-colors">{a.name || cleanResourceId(a.id)}</div>
                    <div className="mt-0.5 text-[11px] text-text-3">{assetTypeLabel(a.type)}</div>
                  </div>
                  {!blastRiskKnown || a.risk_unknown ? (
                    <span className="shrink-0 text-[11px] text-text-3"
                      title={a.risk_unknown ? "An image's findings sit on the packages it ships; open it to see its package findings" : undefined}>risk unknown</span>
                  ) : (a.max_score ?? 0) > 0 && (
                    <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] font-medium tabular-nums ${
                      {
                        page: "border-red/30 bg-red/10 text-red",
                        high: "border-orange/30 bg-orange/10 text-orange",
                        pipeline: "border-amber/30 bg-amber/10 text-amber",
                        monitor: "border-border-subtle bg-surface text-text-3",
                      }[scoreToBand(a.max_score ?? 0)]
                    }`}>{a.max_score}</span>
                  )}
                  <span className="shrink-0 text-[11px] text-text-3 group-hover:text-teal">Open →</span>
                </button>
              ))}
              {blastAssets.filter((a) => a.id !== f.resource_id).length === 0 && (
                <p className="text-[11px] text-text-3">This package reaches 1 asset — graph relationships still building. Check the asset detail for connections.</p>
              )}
            </div>
          ) : blastAssets.length > 3 ? (
            <GraphView
              viewKey="finding-blast"
              centerId={f.resource_id}
              nodes={blastAssets.map((a) => ({
                id: a.id ?? "", label: a.name || a.id || "",
                sub: blastRiskKnown && !a.risk_unknown ? a.type ?? "" : `${a.type ?? ""} · risk unknown`,
                risk: blastRiskKnown && !a.risk_unknown ? a.max_score ?? 0 : undefined,
              }))}
              edges={blastEdges.map((e) => ({ source: e.src_id ?? "", target: e.dst_id ?? "", label: e.edge_type ?? "" }))}
              onNodeClick={(nid) => navigate({ to: "/investigate/assets/$id", params: { id: nid } })}
              onExpand={(nid) => navigate({ to: "/investigate/assets/$id", params: { id: nid } })}
            />
          ) : null}
        </div>
      )}

      {/* Other CVEs on this resource */}
      {f.peers && f.peers.length > 0 && (
        <Card className="mt-3">
          <SectionTitle>Other vulnerabilities on this resource ({f.peers.length})</SectionTitle>
          <div className="space-y-0.5">
            {f.peers.map((p, i) => (
              <div key={`${p.check_id}-${i}`} className="flex flex-wrap items-center gap-2 rounded px-1 py-1 text-[11px] text-text-3">
                <span className="min-w-0 font-mono text-text-2 wrap-anywhere">{p.check_id}</span>
                {/* The peer's own severity, as its page shows it; the band
                    chip beside it is its score's band, a different scale. */}
                {p.severity && <SeverityBadge severity={p.severity} />}
                {!p.score_known && <span>Score unknown</span>}
                {p.score_known && p.score_band && (
                  <span title="The band of this finding's risk score, not its detection severity" className={`rounded border px-1 py-0.5 text-[11px] font-medium ${
                    p.score_band === "page" ? "border-red/30 bg-red/10 text-red"
                    : p.score_band === "high" ? "border-orange/30 bg-orange/10 text-orange"
                    : "border-border-subtle bg-surface-3 text-text-3"
                  }`}>{`${p.score != null ? `score ${p.score} · ` : ""}${bandLabel(p.score_band) || p.score_band}`}</span>
                )}
                {p.type && <span className="text-[11px] text-text-3">{p.type}</span>}
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}

// Move only verbatim repeated clauses, never infer that two limitations mean
// the same thing. The surrounding row and its state stay visible.
function repeatedCoverage(f: FindingContext): string[] {
  if (!f.where) return [];
  const lines = [f.where.location, f.where.running, f.where.exposure, f.where.blast, f.where.origin, f.where.owner, f.where.environment, f.where.fix].map((line) => line.text);
  const candidates = new Set<string>();
  for (const text of lines) {
    if (text.startsWith("unknown: ") && text.length > 28) candidates.add(text.slice(9));
    for (const match of text.matchAll(/\(([^()]{20,})\)/g)) candidates.add(match[1]);
    const dash = text.lastIndexOf(" — ");
    if (dash >= 0 && text.length - dash > 24) candidates.add(text.slice(dash + 3));
  }
  const blastReason = f.blast.known === false ? f.blast.unmeasured_reason : f.blast.lower_bound ? f.blast.lower_bound_reason : undefined;
  if (blastReason && blastReason.length >= 20) candidates.add(blastReason);
  const occurrences = [...lines, ...(blastReason ? [blastReason] : [])];
  return [...candidates].filter((c) => occurrences.filter((text) => text.includes(c)).length > 1)
    .sort((a, b) => b.length - a.length)
    .filter((c, i, all) => !all.slice(0, i).some((longer) => longer.includes(c)));
}

function shortCoverage(text: string, caveats: string[]): string {
  return caveats.reduce((s, caveat) => s.replace(caveat, "see Coverage & assumptions"), text);
}

// Packages are not loaded as nodes in the in-memory graph engine, so linking a
// package finding directly to pkg:* returns 0 nodes. Pick a real graph-loaded
// carrier (running workload, repo, installed image, or blast asset) instead.
type findingSupplyChain = {
  workloads?: Array<{ id?: string; type?: string }>;
  repo_ids?: string[];
};

const ACCOUNT_RESOURCE_TYPES = new Set(["aws_account", "gcp_project", "azure_subscription", "cloud_account"]);

function graphTargetForFinding(
  f: FindingContext,
  isPackage: boolean,
  isAccountResource: boolean,
  images?: Array<{ id?: string }>,
  blastAssets?: Array<{ id?: string }>,
): { seed: string; label: string } | null {
  if (isAccountResource) return null;
  if (!isPackage) {
    return f.resource_id ? { seed: f.resource_id, label: "Open in Graph →" } : null;
  }
  const sc = (f as FindingContext & { supply_chain?: findingSupplyChain }).supply_chain;
  const workload = sc?.workloads?.find((w) => w.id)?.id;
  if (workload) return { seed: workload, label: "Open workload in Graph →" };
  const repo = sc?.repo_ids?.find((r) => r) || f.provenance?.source_repo;
  if (repo) return { seed: repo, label: "Open repo in Graph →" };
  const image = images?.find((img) => img.id)?.id;
  if (image) return { seed: image, label: "Open image in Graph →" };
  const blast = blastAssets?.find((a) => a.id && !isPackageId(a.id))?.id;
  if (blast) return { seed: blast, label: "Open in Graph →" };
  return null;
}

// cleanResourceId makes resource IDs human-readable.
function cleanResourceId(id?: string): string {
  return shortenId(id);
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <span className="mb-2 block text-[11px] uppercase tracking-wide text-text-3">{children}</span>;
}

function Pill({ label, className }: { label: string; className: string }) {
  return <span className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${className}`}>{label}</span>;
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="shrink-0 text-text-3">{label}</dt>
      <dd className={`min-w-0 truncate text-right ${mono ? "font-mono text-[11px] text-text-2" : "text-text-2"}`} title={value}>{value}</dd>
    </div>
  );
}

// routedOwner names the finding's routed owner and the evidence tier, keeping
// "unowned" (resolved to nobody) apart from "not resolved yet". Before
// enrichment has stamped an owner, the resource's own owner tag is the best
// available answer and is shown as such.
function routedOwner(f: FindingContext): string {
  if (f.owner_source === "none") return "unowned";
  if (!f.owner_team) {
    const tagged = f.provenance.owner && f.provenance.owner !== "unknown" ? f.provenance.owner : "";
    return tagged || "not resolved yet";
  }
  return `${ownerDisplay(f.owner_team)} (${f.owner_source}${f.owner_confidence ? `, ${f.owner_confidence}` : ""})`;
}

type BlastView = NonNullable<FindingContext["blast"]>;

/** What the blast graph leaves out. "highest risk first" only when the finding rollup was read (risk_known). */
function blastNote(blast: BlastView, shown: NonNullable<BlastView["graph_assets"]>): string {
  const parts: string[] = [];
  if (blast.graph_assets_truncated) {
    const ranked = blast.risk_known === true && shown.some((a) => (a.max_score ?? 0) > 0);
    parts.push(`graph shows ${Math.max(shown.length - 1, 0)} of ${blast.count}${ranked ? ", highest risk first" : ""}`);
  } else if (blast.truncated) {
    parts.push("showing first");
  }
  if (blast.graph_edges_truncated) parts.push(`${blast.graph_edges?.length ?? 0} of ${blast.graph_edges_total} links drawn`);
  return parts.length > 0 ? ` — ${parts.join("; ")}` : "";
}
