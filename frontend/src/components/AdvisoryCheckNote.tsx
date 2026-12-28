import type { Asset } from "../lib/api";

type AdvisoryCheck = NonNullable<Asset["advisory_check"]>;

// AdvisoryCheckNote says when a package, or some of a repository's SBOM
// packages, have not been checked against advisories yet: their finding count
// of 0 is then because nothing looked, not a clean result. The same field is
// get_asset_context's asset.advisory_check.
export function AdvisoryCheckNote({ check }: { check?: AdvisoryCheck }) {
  if (!check || (check.state !== "not_checked" && check.state !== "unknown")) return null;
  const repo = (check.packages ?? 0) > 0;
  let text: string;
  if (check.state === "unknown") {
    // The server says why it is unknown (a read that stopped at its bound is
    // not a read that failed); without a reason, the read failed.
    text = check.reason ? sentence(check.reason) : "Whether this was checked against advisories could not be read.";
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

// sentence is a reason as a sentence: capitalised, with a full stop.
function sentence(reason: string): string {
  const t = reason.trim();
  return t.charAt(0).toUpperCase() + t.slice(1) + (t.endsWith(".") ? "" : ".");
}
