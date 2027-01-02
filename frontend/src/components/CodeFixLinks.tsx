import type { CodeFixLink } from "../lib/api";
import { useFindingCodeFix } from "../lib/queries";
import { timeAgo } from "../lib/format";

// Control and invisible formatting characters (bidi overrides, zero-width
// joiners) can reorder or hide the text around them.
const HIDDEN = /[\p{Cc}\p{Cf}]/gu;

const clean = (s: string) => s.replace(HIDDEN, "");

// A pull request address is shown as a link only when it is an https address:
// the value is GitHub's own, but a link is the one place text becomes an action.
function isHttps(url: string): boolean {
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

function stateBadge(l: CodeFixLink): { text: string; className: string } {
  if (l.state === "merged")
    return { text: "Merged", className: "border-teal/30 bg-teal/10 text-teal" };
  if (l.state === "closed")
    return {
      text: "Closed, not merged",
      className: "border-border-subtle text-text-3",
    };
  return { text: "Open", className: "border-amber/30 bg-amber/10 text-amber" };
}

// outcomeLine says what the merge did, from what the resource showed after it.
// A merge is not proof of a fix: only a later sync is, and even then the
// finding resolving after the merge is correlation, so it is not worded as the
// pull request's doing.
function outcomeLine(
  l: CodeFixLink,
): { text: string; className: string } | null {
  if (l.outcome === "fixed")
    return {
      text: `Resolved after PR #${l.pr_number} merged`,
      className: "text-teal",
    };
  if (l.outcome === "merged_unchanged") {
    return {
      text: "Merged, but the resource is unchanged: the finding is still open",
      className: "text-red",
    };
  }
  if (l.state === "merged")
    return {
      text: "Merged. Waiting for the next sync of the resource to show whether it changed.",
      className: "text-text-3",
    };
  return null;
}

// CodeFixLinks lists the pull requests agents opened for a finding.
export function CodeFixLinks({ findingId }: { findingId: string }) {
  const q = useFindingCodeFix(findingId);
  const links = q.data?.links ?? [];
  if (q.isError) return <p role="alert" className="mb-4 text-[12px] text-red">Could not load code fixes: {(q.error as Error).message}</p>;
  if (links.length === 0) return null;
  return (
    <section
      aria-label="Code fix pull requests"
      className="mb-4 rounded-lg border border-border-subtle bg-surface p-3"
    >
      <h2 className="mb-2 text-[11px] font-medium uppercase tracking-wide text-text-3">
        Code fix
      </h2>
      <ul className="space-y-2">
        {links.map((l) => {
          const badge = stateBadge(l);
          const outcome = outcomeLine(l);
          return (
            <li key={l.id} className="text-[12px] text-text-2">
              <div className="flex flex-wrap items-center gap-2">
                {isHttps(l.pr_url) ? (
                  <a
                    href={l.pr_url}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="font-medium text-teal hover:underline"
                  >
                    {clean(l.repo)} #{l.pr_number}
                  </a>
                ) : (
                  <span className="font-medium">
                    {clean(l.repo)} #{l.pr_number}
                  </span>
                )}
                <span
                  className={`rounded border px-1 py-0.5 text-[10px] font-medium uppercase ${badge.className}`}
                >
                  {badge.text}
                </span>
                <span className="text-[11px] text-text-3">
                  {l.gate === "pr_review"
                    ? "approved by GitHub's required review"
                    : "plan approved in Vulngraph"}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-text-3">
                Changes{" "}
                <code className="font-mono wrap-anywhere">{clean(l.path) || "the repo"}</code>{" "}
                · linked by {clean(l.linked_by)} {timeAgo(l.linked_at)}
                {l.merged_at ? ` · merged ${timeAgo(l.merged_at)}` : ""}
                {l.outside_files > 0 || l.outside_files_incomplete
                  ? ` · also changes ${l.outside_files}${l.outside_files_incomplete ? "+" : ""} other file${l.outside_files === 1 && !l.outside_files_incomplete ? "" : "s"}${l.outside_files_incomplete ? " (more were not read)" : ""}`
                  : ""}
              </p>
              {outcome && (
                <p className={`mt-0.5 text-[12px] ${outcome.className}`}>
                  {outcome.text}
                </p>
              )}
              {l.poll_error && (
                <p className="mt-0.5 text-[11px] text-text-3">
                  {clean(l.poll_error)}
                </p>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
