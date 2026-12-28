import { Link } from "@tanstack/react-router";
import { useAssetPackageFindings } from "../lib/queries";
import { boundReasons, HOST_OVERLAP_NOTE, isVM, packageFindingsSummary } from "../lib/locations";
import { ErrorNote, KevBadge, Loading, ScoreBadge, SeverityBadge } from "./ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

// PackageFindings is the image or host page's "Findings on its packages":
// findings keyed to the shared package asset. An image's own findings never
// include them. A host's do: its vm_vuln findings are derived from these same
// advisories, placed on the host or its fleet, so the two counts overlap and
// the card says so rather than let a reader add them. A failed read is
// unknown, never a count of 0.
export function PackageFindings({ assetId, assetType }: { assetId: string; assetType?: string }) {
  const q = useAssetPackageFindings(assetId);
  if (q.isLoading) return <Loading />;
  if (q.isError) {
    return (
      <ErrorNote message={`Unknown how many findings are on this asset's packages: ${(q.error as Error).message}. This is not evidence it has none.`} />
    );
  }
  const r = q.data;
  if (!r) return null;
  const known = !(r.total === 0 && r.count_at_least);
  return (
    <div data-testid="package-findings">
      <p className="text-[12px] text-text-2">{packageFindingsSummary(r)}</p>
      {isVM(assetType) && r.total > 0 && (
        <p className="mt-1 text-[11px] text-text-3" data-testid="package-findings-overlap">
          {HOST_OVERLAP_NOTE}
        </p>
      )}
      {known && r.total > 0 && (
        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-text-3">
          {SEVERITIES.filter((s) => (r.by_severity[s] ?? 0) > 0).map((s) => (
            <span key={s} className="inline-flex items-center gap-1">
              <SeverityBadge severity={s} /> {r.by_severity[s]}
            </span>
          ))}
          {r.max_score > 0 && (
            <span className="inline-flex items-center gap-1">
              {r.unscored_count > 0 ? "highest stored score" : "max score"} <ScoreBadge score={r.max_score} band={r.max_score_band} />
            </span>
          )}
          {r.unscored_count > 0 && <span>{r.unscored_count} scores missing or stale</span>}
        </div>
      )}
      {r.packages_truncated && (
        <p className="mt-1.5 text-[11px] text-text-3">
          Only the first {r.packages_count} packages were read; more may carry findings, so these counts are lower bounds.
        </p>
      )}
      {known && r.total > 0 && r.count_at_least && !r.packages_truncated && (
        <p className="mt-1.5 text-[11px] text-text-3">There may be more: {boundReasons(r).join("; ")}.</p>
      )}
      {r.top.length > 0 && (
        <ul className="mt-2 space-y-1">
          {r.top.map((f) => (
            <li key={f.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-[11px]">
              <SeverityBadge severity={f.severity} />
              <Link to="/investigate/findings/$id" params={{ id: f.id }} className="max-w-[28rem] truncate text-teal hover:underline">
                {f.title}
              </Link>
              <span className="font-mono text-text-2">
                {f.package || f.package_id}
                {f.version ? ` ${f.version}` : ""}
              </span>
              {f.fixed_version && <span className="text-text-3">fixed in {f.fixed_version}</span>}
              {f.known_exploited && <KevBadge />}
              {!f.score_known && (
                <span className="text-text-3" title="Enrichment has not scored this finding, or the score is stale.">
                  score not current
                </span>
              )}
              {f.suppression_known && f.is_suppressed && <span className="text-text-3">suppressed</span>}
              {f.suppression_known && f.exception_expired && <span className="text-amber">exception expired</span>}
              {!f.suppression_known && <span className="text-text-3">suppression unknown</span>}
            </li>
          ))}
        </ul>
      )}
      {r.total > r.top.length && r.top.length > 0 && (
        <p className="mt-1 text-[11px] text-text-3">
          Showing the {r.top.length} highest-scoring of {r.count_at_least ? "at least " : ""}{r.total}.
        </p>
      )}
    </div>
  );
}
