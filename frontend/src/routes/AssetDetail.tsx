import { useState, useEffect, useRef } from "react";
import { Link, useNavigate, useParams, useRouterState } from "@tanstack/react-router";
import { useAsset, useAssetLocations, useBlastRadius, useFinding, useFindings, useAssetChanges } from "../lib/queries";
import { APIError, type Finding } from "../lib/api";
import { BackLink, Card, DetailSkeleton, Empty, ErrorNote, KevBadge, Loading, ScoreBadge, SeverityBadge } from "../components/ui";
import { GraphView } from "../components/GraphView";
import { assetNodeRisk } from "../components/graph/nodeRisk";
import { GlobeIcon, headerTypeLabel, providerClass, providerLabel, providerTitle, typeMetaFor } from "../lib/assetMeta";
import { timeAgo as timeAgoBase } from "../lib/format";
import { changeCountLabel, presentMetadata } from "../lib/assetMetadata";
import { exposureView, isExposureClaim } from "../lib/exposure";
import { environmentLabel } from "../lib/environment";
import { openAssistant } from "../lib/assistant";
import { useAssetClassification, ClassificationBadges } from "../components/DataClassification";
import { Notes } from "../components/Notes";
import { AssetClaims } from "../components/AssetClaims";
import { RuntimeEvents, canReceiveRuntimeEvents } from "../components/RuntimeEvents";
import { AssetChangeRows } from "../components/AssetChangeRows";
import { ExposureStatus } from "../components/AssetDetailPanel";
import { DiskScanPanel, isDiskScanVM } from "../components/DiskScanPanel";
import { InstalledIn } from "../components/InstalledIn";
import { PackageFindings } from "../components/PackageFindings";
import { AdvisoryCheckNote } from "../components/AdvisoryCheckNote";
import { AlertCoverageNote } from "../components/AlertCoverageNote";
import { ClusterCoverageBanner } from "../components/KubernetesCoverage";
import { identityRiskNote } from "../lib/findingSignals";
import { blastHeading, blastUnwalkedReason, blastWalkDirection, canAttackWalk, emptyBlastNotice, formatBoundReasons, hasPackageList, installProbe, installedSummary, isPackageId, reachers, type BlastDir, type Probe } from "../lib/locations";
import { GraphRetrying } from "../components/GraphRetrying";
import { blastHeadingCount } from "../lib/blastFloor";

const timeAgo = (iso?: string) => timeAgoBase(iso, "compact");

const BLAST_DIRS: { value: BlastDir; label: string }[] = [
  { value: "attack", label: "Can reach" },
  { value: "in", label: "Reached by" },
  { value: "both", label: "Both" },
];

export function AssetDetail() {
  const { id } = useParams({ from: "/investigate/assets/$id" });
  const navigate = useNavigate();
  const hash = useRouterState({ select: (s) => s.location.hash });
  const asset = useAsset(id);
  // A package or sink asset (like an S3 bucket or secret) has no blast radius
  // of its own: what matters is what reaches it, so its default walk is incoming.
  const [blastChoice, setBlastChoice] = useState<BlastDir | null>(null);
  useEffect(() => {
    setBlastChoice(null);
  }, [id]);
  const isPackage = asset.data?.type === "package" || isPackageId(id);
  const canAttack = canAttackWalk(asset.data?.type, id);
  const defaultDir: BlastDir = canAttack ? "attack" : "in";
  const blastDir: BlastDir = blastChoice && (blastChoice !== "attack" || canAttack) ? blastChoice : defaultDir;
  const blastRef = useRef<HTMLDivElement>(null);

  // Scroll to blast-radius section when linked from a finding's "N reachable" link
  useEffect(() => {
    if (hash === "blast-radius" && blastRef.current) {
      const timer = setTimeout(() => blastRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 300);
      return () => clearTimeout(timer);
    }
  }, [id, hash, asset.data]);
  const blastEnabled = (!!asset.data || isPackageId(id)) && (blastDir !== "attack" || canAttack);
  const blast = useBlastRadius(id, blastWalkDirection(blastDir, isPackage), blastEnabled);
  const locations = useAssetLocations(id, isPackage);
  // An empty outgoing walk says nothing about what reaches the asset, so
  // "Isolated" waits for the incoming walk.
  const outboundEmpty = blastDir === "attack" && blast.data !== undefined && blast.data.reachable === 0;
  const incomingWalk = useBlastRadius(id, blastWalkDirection("in", isPackage), outboundEmpty);
  // What reaches the asset: the assets besides it, and the internet, which a
  // reached-by walk returns as a sentinel. Only a reached-by walk counts it.
  const reach = blast.data ? reachers(blast.data) : { assets: 0, internet: false };
  const reachedByInternet = blastDir === "in" && !isPackage && reach.internet;
  // Nodes the walk shows an exposure edge leaving: the attack-path list's
  // entries and the Exposed filter's matches.
  const exposedIDs = new Set((blast.data?.edges ?? []).filter((e) => e.edge_type === "exposed_to_internet").map((e) => e.src_id));
  const reachedProbe = (q: typeof blast): Probe => {
    const p = probeOf(q, (d) => {
      const r = reachers(d);
      return r.assets + (r.internet && !isPackage ? 1 : 0);
    });
    return q.data?.lower_bound ? { ...p, floor: q.data.lower_bound_reason } : p;
  };
  const findings = useFindings({ resource_id: id });
  const findingItems = findings.data?.pages.flatMap((p) => p.items) ?? [];
  // findingItems is a single ~200-row page of an infinite query never advanced
  // here — prefer the asset's server-computed finding_count (as
  // AssetDetailPanel.tsx does), falling back to the page length only if that
  // aggregate is unavailable, so a busy asset's true count is never silently
  // clamped to the page size.
  // finding_count is the rollup's; an unread rollup's 0 is not a count.
  // An image's rollup also counts what its packages carry, which this
  // asset's own findings list does not hold.
  const findingTotal = asset.data?.risk_known && !asset.data.risk_includes_packages ? asset.data.finding_count : findingItems.length;
  // An image's rollup with its packages is a floor when some packages were
  // not judged (risk_lower_bound): its count and worst score are "at least".
  const packageRisk = asset.data?.risk_known && asset.data.risk_includes_packages ? asset.data : undefined;
  const riskFloor = packageRisk?.risk_lower_bound ? "at least " : "";
  const riskFloorWhy = packageRisk?.risk_lower_bound
    ? `a lower bound: ${formatBoundReasons(packageRisk.risk_lower_bound_reasons ?? [], packageRisk.metadata?.package_cve_gap || (packageRisk as { cve_gap?: string }).cve_gap) || "some packages were not judged"}`
    : "";
  const classification = useAssetClassification(id);
  const classes = (classification.data?.classes ?? []).filter(Boolean);
  const context = presentMetadata(
    asset.data?.metadata,
    isPackage ? PACKAGE_HIDDEN_METADATA : asset.data?.type === "container_image" ? IMAGE_HIDDEN_METADATA : undefined,
    asset.data?.type,
  );

  function openChat() {
    const a = asset.data;
    const name = a?.name || id;
    const type = a?.type ?? "";
    const score = a?.max_score ?? 0;
    const facts: string[] = [];
    if (type) facts.push(`type: ${type}`);
    if (a?.provider) facts.push(`provider: ${a.provider}`);
    if (score > 0) facts.push(`risk score: ${riskFloor}${score}${riskFloorWhy ? ` (${riskFloorWhy})` : ""}`);
    if (packageRisk) {
      facts.push(`${riskFloor}${packageRisk.finding_count} findings with its packages${riskFloorWhy ? ` (${riskFloorWhy})` : ""}`);
    } else if (findingTotal > 0) facts.push(`${findingTotal} findings`);
    facts.push(`asset ID: ${id}`);
    openAssistant({
      subject: `Investigate asset: ${name}`,
      facts,
      question: "What is the risk? Run a graph query to find connections and summarise the threat.",
    });
  }

  return (
    <div>
      <BackLink to="/investigate/assets" label="Assets" />

      {asset.isLoading && <DetailSkeleton />}
      {asset.isError && <ErrorNote message={(asset.error as Error).message} />}
      {asset.data && (
        <>
          {(() => {
            const meta = typeMetaFor(asset.data.type);
            const Icon = meta.icon;
            const exposure = exposureView(asset.data.exposure_tier);
            const internetFacing = isExposureClaim(asset.data.exposure_tier);
            return (
              <div className="mb-4 flex items-start justify-between gap-3">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ${meta.bg}`}>
                  <Icon className={`h-5 w-5 ${meta.color}`} />
                </span>
                <div className="min-w-0">
                  <h1 className="truncate font-display text-lg text-text">{asset.data.name || asset.data.id}</h1>
                  <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px]">
                    {!isPackage && (
                      <span title={providerTitle(asset.data.provider)} className={`inline-flex rounded border px-1.5 py-0.5 font-medium uppercase ${providerClass(asset.data.provider)}`}>
                        {providerLabel(asset.data.provider)}
                      </span>
                    )}
                    <span className="text-text-3">{headerTypeLabel(asset.data.type)}</span>
                    {internetFacing ? (
                      <span title={exposure.title} className="inline-flex items-center gap-1 rounded border border-orange/30 bg-orange/10 px-1.5 py-0.5 font-medium text-orange">
                        <GlobeIcon className="h-3 w-3" /> {exposure.label}
                      </span>
                    ) : (
                      // Not exposed and exposure unknown are different answers;
                      // the Assets list sends a row with no claim here to tell them apart.
                      !isPackage && asset.data.exposure_tier && <ExposureStatus tier={asset.data.exposure_tier} reach={asset.data.internet_reach} />
                    )}
                  </div>
                </div>
              </div>
              <button
                onClick={openChat}
                className="shrink-0 rounded-lg border border-teal/30 bg-teal/10 px-3 py-1.5 text-[11px] font-medium text-teal transition-colors hover:bg-teal/20"
              >
                Ask AI →
              </button>
              </div>
            );
          })()}
          {asset.data.type === "github_repo" && <AlertCoverageNote metadata={asset.data.metadata} />}
          <ClusterCoverageBanner assetId={asset.data.id} assetType={asset.data.type} />
          <AdvisoryCheckNote check={asset.data.advisory_check} />
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <Card>
              <span className="mb-2 block text-[11px] uppercase text-text-3">Details</span>
              <dl className="space-y-1.5 text-xs">
                <Row label="Resource ID" value={asset.data.id} mono />
                {isPackage ? (
                  // One package asset serves every image that ships it, so its own
                  // provider, region and account describe whichever scan wrote it last.
                  <Row label="Installed in" value={
                    locations.isError ? "unknown — could not be read"
                      : locations.data ? installedSummary(locations.data) : "…"
                  } />
                ) : (
                  <>
                    {/* For Kubernetes the "region" IS the cluster name — label it so. */}
                    <Row label={asset.data.provider === "kubernetes" ? "Cluster" : "Region"} value={asset.data.region ?? "—"} />
                    <Row label="Account" value={asset.data.account_id ?? "—"} mono />
                  </>
                )}
                <Row label="Environment" value={environmentLabel(asset.data.environment, asset.data.environment_source)} />
                <Row label="Owner" value={ownerLabel(asset.data.owner)} title={asset.data.owner?.evidence} />
                {asset.data.admin_known !== undefined && (
                  <Row label="Administrator" value={adminLabel(asset.data.admin_known, asset.data.is_admin, asset.data.admin_denies, asset.data.admin_unless_scp, asset.data.admin_grant)} />
                )}
                <Row label="Last seen" value={`${timeAgo(asset.data.last_seen)} (${new Date(asset.data.last_seen).toLocaleString()})`} />
              </dl>
            </Card>
            {(context.rows.length > 0 || context.raw.length > 0) && (
              <Card>
                <span className="mb-2 block text-[11px] uppercase text-text-3">Context</span>
                <dl className="space-y-1.5 text-xs">
                  {context.rows.map((r) =>
                    r.items && r.items.length > 0
                      ? <ListRow key={r.key} label={r.label} items={r.items} />
                      : <Row key={r.key} label={r.label} value={r.value} mono={r.mono} />,
                  )}
                </dl>
                {context.raw.length > 0 && <RawMetadata entries={context.raw} />}
              </Card>
            )}
            {(asset.data.public_ip || asset.data.private_ip || asset.data.domain || asset.data.endpoint) && (
              <Card>
                <span className="mb-2 block text-[11px] uppercase text-text-3">Network</span>
                <dl className="space-y-1.5 text-xs">
                  {asset.data.public_ip && <Row label="Public IP" value={asset.data.public_ip} mono accent />}
                  {asset.data.private_ip && <Row label="Private IP" value={asset.data.private_ip} mono />}
                  {asset.data.domain && <Row label={asset.data.metadata?.private === "true" ? "Domain (private zone)" : "Domain"} value={asset.data.domain} mono accent={asset.data.metadata?.private !== "true"} />}
                  {asset.data.endpoint && <Row label="Endpoint" value={asset.data.endpoint} mono />}
                </dl>
              </Card>
            )}
            {asset.data.tags && Object.keys(asset.data.tags).length > 0 && (
              <Card>
                <span className="mb-2 block text-[11px] uppercase text-text-3">Tags</span>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(asset.data.tags).map(([k, v]) => (
                    <span key={k} className="rounded border border-border-subtle bg-surface px-1.5 py-0.5 text-[11px] text-text-2">
                      {k}: {v}
                    </span>
                  ))}
                </div>
              </Card>
            )}
            <GraphRetrying state={classification} />
            {classes.length > 0 && (
              <Card>
                <span className="mb-2 block text-[11px] uppercase text-text-3">Data classification</span>
                <ClassificationBadges row={classification.data} />
              </Card>
            )}
            {isPackage && (
              <Card className="md:col-span-2">
                <span className="mb-2 block text-[11px] uppercase text-text-3">Installed in</span>
                <InstalledIn assetId={id} />
              </Card>
            )}
            {hasPackageList(asset.data.type) && (
              <Card className="md:col-span-2">
                <span className="mb-2 block text-[11px] uppercase text-text-3">Findings on its packages</span>
                <PackageFindings assetId={id} assetType={asset.data.type} />
              </Card>
            )}
            <Card className="md:col-span-2">
              <span className="mb-2 block text-[11px] uppercase text-text-3">Notes</span>
              <Notes subjectKind="asset" subjectId={id} />
            </Card>
            <Card className="md:col-span-2">
              <span className="mb-2 block text-[11px] uppercase text-text-3">Declared knowledge</span>
              <AssetClaims assetId={id} />
            </Card>
            {canReceiveRuntimeEvents(asset.data.type) && (
              <Card className="md:col-span-2">
                <span className="mb-2 block text-[11px] uppercase text-text-3">Runtime events</span>
                <RuntimeEvents assetId={id} assetName={asset.data.name} />
              </Card>
            )}
          </div>

          {isDiskScanVM(asset.data.type) && <DiskScanPanel assetId={id} />}

          <h2 className="mb-2 mt-6 font-display text-sm text-text">
            Findings
            {findings.data && (
              <span className="ml-2 text-[11px] text-text-3">
                {findingTotal} on this asset
                {findingItems.length < findingTotal && ` (showing top ${findingItems.length})`}
              </span>
            )}
            {packageRisk && (
              <span className="ml-2 text-[11px] text-text-3" title={riskFloorWhy || undefined}>
                · {riskFloor}{packageRisk.finding_count.toLocaleString()} with its packages, worst score {riskFloor}{packageRisk.max_score}
                {riskFloorWhy && <span className="text-amber"> ({riskFloorWhy})</span>}
              </span>
            )}
          </h2>
          {findings.isLoading && <Loading />}
          {findings.isError && <ErrorNote message="Findings unavailable — this is not evidence the asset has none." />}
          {findings.data && !findings.isError && findingItems.length === 0 && <Empty message="No findings on this asset." />}
          {!findings.isError && findingItems.length > 0 && (
            <div className="space-y-px">
              {findingItems.map((f) => (
                <AssetFindingRow key={f.id} finding={f} />
              ))}
            </div>
          )}

          <AssetChangeTimeline assetId={id} />

          <div ref={blastRef} id="blast-radius" className="mb-2 mt-6 flex items-center gap-3 scroll-mt-16">
            <h2 className="font-display text-sm text-text">
              {blastHeading(blastDir, isPackage, 0).title}
              <span className="ml-2 text-[11px] text-text-3">{blast.data ? blastHeadingCount(blastDir, blast.data, blastHeading(blastDir, isPackage, blast.data.reachable, reachedByInternet).count, reachedByInternet) : "—"}</span>
            </h2>
            {!isIdentityAsset(asset.data?.type) && (
              <div className="ml-auto flex items-center gap-1">
                {BLAST_DIRS.map((d) => {
                  const disabled = d.value === "attack" && !canAttack;
                  return (
                    <button
                      key={d.value}
                      onClick={() => !disabled && setBlastChoice(d.value)}
                      disabled={disabled}
                      title={disabled ? (blastUnwalkedReason(asset.data?.type, id) || "This asset type has no blast radius of its own") : undefined}
                      className={`rounded px-1.5 py-0.5 text-[11px] ${
                        disabled
                          ? "cursor-not-allowed opacity-40 text-text-3"
                          : blastDir === d.value
                            ? "bg-surface-3 text-text"
                            : "text-text-3 hover:text-text-2"
                      }`}
                    >
                      {d.label}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          {blast.isLoading && <Loading />}
          {blast.isError && (
            blast.error instanceof APIError && blast.error.status === 422 ? (
              <p className="mb-2 text-[11px] text-amber">{blast.error.message}</p>
            ) : (
              <ErrorNote message={`Reachability not measured: ${(blast.error as Error).message}`} />
            )
          )}
          {blast.data?.lower_bound && (
            <p className="mb-2 text-[11px] text-amber">A lower bound: {blast.data.lower_bound_reason}</p>
          )}
          {blast.data?.via_pods !== undefined && (
            <p className="mb-2 text-[11px] text-text-3">
              {blast.data.via_pods === 0
                ? "This workload has no pods in the inventory, so there is nothing to walk."
                : `Through its ${blast.data.via_pods} pod${blast.data.via_pods !== 1 ? "s" : ""}: a workload's own row has no outgoing edges, its pods do.`}
            </p>
          )}
          {isIdentityAsset(asset.data?.type) && !canAttack && (
            <p className="mb-2 text-[11px] text-amber">
              Outgoing reach is unmeasured: {blastUnwalkedReason(asset.data?.type, id)}.
            </p>
          )}
          {blast.data && blast.data.reachable === 0 && !reachedByInternet && (
            isIdentityAsset(asset.data?.type) ? (
              <div className="rounded-lg border border-border-subtle bg-surface p-4 text-[11px] text-text-2">
                <span className="mb-1 block font-medium text-text">Identity asset</span>
                {!canAttack ? (
                  <>
                    Nothing modelled reaches this identity. {identityRiskNote(findings.isError ? undefined : findingItems, findingTotal)}
                  </>
                ) : (
                  <>
                    Blast radius follows every edge type in the graph, identity edges (role assumption,
                    role bindings, secret access) included, and found nothing reachable from this
                    identity{blast.data.lower_bound ? " among the edges it models; the grants named above are not modelled, so its reach is unmeasured, not zero" : ""}. {identityRiskNote(findings.isError ? undefined : findingItems, findingTotal)}
                  </>
                )}
              </div>
            ) : (
              <Empty message={emptyBlastNotice(
                blastDir,
                blastDir === "attack" ? reachedProbe(incomingWalk) : reachedProbe(blast),
                isPackage ? installProbe(locations) : undefined,
              ).message} />
            )
          )}
          {blast.data && (blast.data.reachable > 0 || reachedByInternet) && (
            <GraphView
              viewKey="asset-reach"
              centerId={id}
              nodes={[
                ...blast.data.assets.map((a) => ({
                  id: a.id, label: a.name || a.id, sub: a.type, risk: assetNodeRisk(a),
                  exposed: exposedIDs.has(a.id) || (a.id === id && isExposureClaim(asset.data?.exposure_tier)),
                })),
                // Sentinels are drawn so the edges ending at them have an end; they are not counted.
                ...blast.data.sentinels.map((s) => ({ id: s.id, label: s.id, sub: s.type, risk: 0, synthetic: true })),
              ]}
              edges={blast.data.edges.map((e) => ({ source: e.src_id, target: e.dst_id, label: e.edge_type }))}
              // The walk says which nodes the internet reaches (its exposure
              // edges, the asset's own claim); it carries no KEV, exploitable
              // or toxic-combo signal, so those filters are not offered.
              knownSignals={["exposed"]}
              onNodeClick={(nid) => nid !== id && navigate({ to: "/investigate/assets/$id", params: { id: nid } })}
              onExpand={(nid) => navigate({ to: "/investigate/assets/$id", params: { id: nid } })}
            />
          )}
          {blast.data?.truncated && (
            <p className="mt-2 text-[11px] text-text-3">
              {blast.data.via_pods !== undefined
                ? "Results truncated — this workload has more pods than are walked, or a walk was cut short, so this is a lower bound."
                : "Results truncated — showing the first reachable assets."}
            </p>
          )}
        </>
      )}
    </div>
  );
}

// Image coordinates the single package asset cannot honestly carry: they belong
// to whichever image wrote the asset last. Each image's own page and the
// Installed-in table show them per image.
// provider_as_of is the bookkeeping time of a carried provider, not a fact
// about the package.
const PACKAGE_HIDDEN_METADATA = new Set(["image_ref", "image_id", "in_registry", "pushed_at", "cluster", "provider_as_of"]);

// A stored registry verdict expires 72 hours after its listing, which the raw
// metadata cannot show: an expired in_registry would still read "true". The
// locations read (GET /api/assets/{id}/locations) gives the checked verdict.
// The push time does not go stale and stays shown.
const IMAGE_HIDDEN_METADATA = new Set(["in_registry", "in_registry_as_of"]);

function probeOf<T>(q: { isError: boolean; data?: T }, count: (d: T) => number): Probe {
  if (q.isError) return { status: "error", count: 0 };
  if (q.data === undefined) return { status: "loading", count: 0 };
  return { status: "ready", count: count(q.data) };
}

// AssetFindingRow renders one finding on an asset's detail page with inline
// expansion — same pattern as the Findings page cluster instances.
function AssetFindingRow({ finding: f }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const detail = useFinding(open ? f.id : "");
  const ctx = detail.data;

  return (
    <div className={`rounded border border-border-subtle/50 ${open ? "border-teal/20 bg-surface/60" : "hover:bg-surface/40"} transition-colors`}>
      <button onClick={() => setOpen(v => !v)}
        className="flex w-full items-center gap-3 px-3 py-2 text-left">
        <ScoreBadge score={f.score} band={f.score_band} />
        <div className="min-w-0 flex-1">
          <span className="text-[12px] font-medium text-text">{f.title}</span>
          {f.known_exploited && <KevBadge className="ml-2" />}
        </div>
        <SeverityBadge severity={f.severity} />
        <span className="text-[11px] text-text-3">{f.check_id ?? f.type}</span>
        <span className="shrink-0 text-[11px] text-text-3">{open ? "▾" : "▸"}</span>
      </button>

      {open && (
        <div className="border-t border-border-subtle/40 px-3 pb-3 pt-2">
          {detail.isLoading && <Loading rows={2} />}
          {ctx && (
            <div className="space-y-2">
              {ctx.remediation && (
                <div className="rounded border border-teal/20 bg-teal/5 px-2.5 py-1.5 text-[11px]">
                  <span className="font-semibold text-teal">Fix: </span><span className="text-text-2">{ctx.remediation}</span>
                </div>
              )}
              {ctx.reasoning?.summary && (
                <div className="rounded border border-border-subtle bg-surface-2 px-2.5 py-1.5 text-[11px]">
                  <div className="mb-0.5 flex items-center gap-1.5 text-[11px] uppercase tracking-wide text-text-3">
                    Agent analysis
                    {ctx.reasoning.outcome && <span className={`rounded px-1.5 py-0.5 font-medium ${ctx.reasoning.outcome === "escalated" ? "bg-orange/10 text-orange" : "bg-teal/10 text-teal"}`}>{ctx.reasoning.outcome.replace(/_/g, " ")}</span>}
                  </div>
                  <p className="text-text-2">{ctx.reasoning.summary}</p>
                </div>
              )}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                {(ctx.blast?.count ?? 0) > 0 && ctx.resource_id && (
                  <Link to="/investigate/assets/$id" params={{ id: ctx.resource_id }} onClick={e => e.stopPropagation()}
                    className="text-[11px] text-teal hover:underline">
                    {ctx.blast!.count} reachable asset{ctx.blast!.count !== 1 ? "s" : ""} →
                  </Link>
                )}
                <Link to="/investigate/findings/$id" params={{ id: f.id }} onClick={e => e.stopPropagation()}
                  className="text-[11px] text-text-3 hover:text-teal">Full detail →</Link>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// Identity assets (IAM users, roles, service accounts) get their own empty
// blast-radius state: the walk follows identity edges too, so an identity with
// assume-role or secret-access edges has a non-zero radius, but one with none
// usually carries its risk in privilege-escalation findings instead.
function isIdentityAsset(type?: string): boolean {
  if (!type) return false;
  return ["iam_user", "iam_role", "gcp_service_account", "service_account"].includes(type);
}

// adminLabel states an AWS role's or user's admin signal. An unread policy,
// boundary or SCP leaves it unknown, which is never shown as "no". A narrow
// Deny an admin holds (a region lock, a CloudTrail guardrail) is named.
function adminLabel(known: boolean, isAdmin?: boolean, denies?: string, unlessSCP?: boolean, grant?: boolean): string {
  if (!known && unlessSCP) return "unconfirmed — its policies grant admin, but the organization's SCPs were not read";
  if (!known && grant) return "unconfirmed — its policies hold an admin-wide grant a Condition, boundary or Deny may narrow";
  if (!known) return "unknown — policies, boundary or SCPs not fully read";
  if (!isAdmin) return "no";
  return denies ? `yes — every action, every resource, except ${denies}` : "yes — unrestricted (every action, every resource)";
}

// RawMetadata keeps the internal metadata (provenance stamps, snapshots, JSON
// documents) reachable for debugging without presenting it as context.
function RawMetadata({ entries }: { entries: [string, string][] }) {
  return (
    <details className="mt-2 border-t border-border-subtle pt-2 text-[11px]">
      <summary className="cursor-pointer select-none text-text-3 hover:text-text-2">Raw metadata ({entries.length})</summary>
      <dl className="mt-1.5 space-y-1.5">
        {entries.map(([k, v]) => (
          <div key={k}>
            <dt className="font-mono text-text-3 wrap-anywhere">{k}</dt>
            <dd className="max-h-32 overflow-auto whitespace-pre-wrap break-all rounded bg-surface-2 px-1.5 py-1 font-mono text-text-2">{v}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}

// ListRow shows structured metadata (firewall rules, interfaces) one entry per
// line; past the first few the rest open on demand.
const LIST_ROW_SHOWN = 20;

function ListRow({ label, items }: { label: string; items: string[] }) {
  const line = (it: string, i: number) => <li key={i} className="wrap-anywhere">{it}</li>;
  return (
    <div>
      <dt className="text-text-3">{label} ({items.length})</dt>
      <dd>
        <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-text-2">{items.slice(0, LIST_ROW_SHOWN).map(line)}</ul>
        {items.length > LIST_ROW_SHOWN && (
          <details className="mt-1 text-[11px]">
            <summary className="cursor-pointer select-none text-text-3 hover:text-text-2">{items.length - LIST_ROW_SHOWN} more</summary>
            <ul className="mt-1 space-y-0.5 font-mono text-text-2">{items.slice(LIST_ROW_SHOWN).map(line)}</ul>
          </details>
        )}
      </dd>
    </div>
  );
}

// ownerLabel states the resolved owner GET /api/assets/{id} serves, with its
// source and confidence, the same verdict the Assets list and MCP
// get_asset_context give. An absent owner is a failed resolution, never
// "unowned".
const OWNER_SOURCE: Record<string, string> = { tag: "tag", codeowners: "CODEOWNERS", iac: "IaC repo" };

function ownerLabel(owner?: { team: string; source: string; confidence?: string }): string {
  if (!owner) return "unknown — could not be resolved";
  if (owner.source === "none") return "unowned — no owner tag, CODEOWNERS rule or declaring repo";
  const via = [OWNER_SOURCE[owner.source] ?? owner.source, owner.confidence && `${owner.confidence} confidence`].filter(Boolean).join(", ");
  return `${owner.team} (from ${via})`;
}

function Row({ label, value, mono, accent, title }: { label: string; value: string; mono?: boolean; accent?: boolean; title?: string }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="shrink-0 text-text-3">{label}</dt>
      <dd className={`min-w-0 truncate text-right ${accent ? "text-teal" : "text-text-2"} ${mono ? "font-mono text-[11px]" : ""}`} title={title || value}>
        {value}
      </dd>
    </div>
  );
}

// AssetChangeTimeline shows the per-field change history of an asset (drift
// timeline) — what changed, from what, to what, and when. Renders nothing when
// a successful read finds no recorded changes, so it stays out of the way on
// stable assets; a failed read says the history was not read, never nothing.
function AssetChangeTimeline({ assetId }: { assetId: string }) {
  const { data, isError } = useAssetChanges(assetId);
  if (isError) {
    return (
      <>
        <h2 className="mb-2 mt-6 font-display text-sm text-text">Change history</h2>
        <ErrorNote message="Change history not read: this asset's changes are unknown, not none." />
      </>
    );
  }
  const changes = data?.changes ?? [];
  if (changes.length === 0 && !data?.truncated) return null;
  return (
    <>
      <h2 className="mb-2 mt-6 font-display text-sm text-text">
        Change history
        <span className="ml-2 text-[11px] text-text-3">{changeCountLabel(changes)}</span>
      </h2>
      <AssetChangeRows changes={changes} />
      {data?.truncated && <p className="text-text-3">History is truncated to the first 100 records.</p>}
    </>
  );
}
