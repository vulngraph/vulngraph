import type { components } from "../lib/api.gen";

type AdvisoryCheck = NonNullable<components["schemas"]["Asset"]["advisory_check"]>;

// AdvisoryCheckNote says when a package, or some of a repository's SBOM
// packages, have not been checked against advisories yet: their finding count
// of 0 is then because nothing looked, not a clean result. The same field is
// get_asset_context's asset.advisory_check.
export function AdvisoryCheckNote({ check }: { check?: AdvisoryCheck }) {
  if (!check || (check.state !== "not_checked" && check.state !== "unknown")) return null;
  const repo = (check.packages ?? 0) > 0;
  let text: string;
  if (check.state === "unknown") {
    text = "Whether this was checked against advisories could not be read.";
  } else if (repo) {
    const n = check.not_checked ?? 0;
    text = `${check.not_checked_lower_bound ? "At least " : ""}${n} of ${check.packages} packages have not been checked against advisories yet.`;
  } else {
    text = "Not yet checked against advisories.";
  }
  return (
    <div role="note" className="mb-3 rounded border border-amber/30 bg-amber/5 px-3 py-2 text-[11px] text-amber">
      <span className="font-medium">{text}</span> Their findings appear once the advisory match reaches them; no findings
      until then is not a clean result.
    </div>
  );
}
