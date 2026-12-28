import { Link } from "@tanstack/react-router";
import type { Note, NoteGap } from "../lib/api";
import { useState } from "react";
import { useAcceptProposal, useClaimProposals, useDeleteNote, useKnowledgeGaps } from "../lib/queries";
import { Card, ErrorNote, Loading } from "../components/ui";
import { ConfirmButton } from "../components/form";
import { timeAgo } from "../lib/format";
import { RELATION_LABEL, audienceLabel, parseAcceptAudience, valueParts, type ClaimRelation } from "../lib/claims";

function Value({ n }: { n: Pick<Note, "relation" | "value"> }) {
  return (
    <>
      {valueParts(n).map((p) => (
        <span key={p.label} className="mr-3">
          <span className="text-text-3">{p.label} </span>
          <span className="whitespace-pre-wrap font-mono">{p.text}</span>
        </span>
      ))}
    </>
  );
}

function Subject({ n }: { n: Pick<Note, "subject_kind" | "subject_id"> }) {
  if (n.subject_kind === "account") return <span>account {n.subject_id}</span>;
  if (n.subject_kind === "estate") return <span>estate</span>;
  if (n.subject_kind === "repo") return <span>repo {n.subject_id}</span>;
  return (
    <span>
      asset{" "}
      <Link to="/investigate/assets/$id" params={{ id: n.subject_id }} className="text-teal hover:underline">
        {n.subject_id}
      </Link>
    </span>
  );
}

// Claims agents proposed, for an admin to accept or reject. Accepting sends the
// content_hash that is on screen, so a claim that changed since is refused; the
// person who owns the credential that proposed a claim cannot accept it, and the
// server's reason is shown on that row. A proposal is a lead for the agent that
// made it and invisible to every other agent until someone accepts it.
export function AgentProposals() {
  const q = useClaimProposals("agent");
  return (
    <Card className="max-w-3xl">
      <h2 className="mb-1 font-display text-sm text-text">Proposed by agents</h2>
      <p className="mb-3 text-xs text-text-3">
        An agent that established a fact it cites evidence for can propose it. Until you accept it, only the agent that
        proposed it sees it, as a lead; accepting makes it an attested claim every agent reads. You cannot accept a
        proposal made by one of your own API keys.
      </p>
      {q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load proposals: ${(q.error as Error).message}`} />}
      {q.data && q.data.length === 0 && <p className="text-xs text-text-3">No proposals are waiting.</p>}
      {q.data?.map((n) => <ProposalRow key={n.id} proposal={n} />)}
    </Card>
  );
}

// Leads a repo's own context file declared about an account it says it deploys. The
// repo is saying it about itself: nothing here is confirmed until you accept it, and
// rejecting one only holds while the file stays as it is.
export function FileLeads() {
  const q = useClaimProposals("file");
  return (
    <Card className="max-w-3xl">
      <h2 className="mb-1 font-display text-sm text-text">Leads from repo files</h2>
      <p className="mb-3 text-xs text-text-3">
        What a repo says about an account in its .vulngraph/context.yaml is a lead until you accept it or the account&rsquo;s
        infrastructure agrees. Rejecting one keeps it out while the file is at the same revision; a changed file may
        raise it again as a lead.
      </p>
      {q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load leads: ${(q.error as Error).message}`} />}
      {q.data && q.data.length === 0 && <p className="text-xs text-text-3">No leads are waiting.</p>}
      {q.data?.map((n) => <ProposalRow key={n.id} proposal={n} />)}
    </Card>
  );
}

function ProposalRow({ proposal: n }: { proposal: Note }) {
  const accept = useAcceptProposal();
  const reject = useDeleteNote();
  const by = n.proposed_by;
  // Who an accepted account or estate claim is shown to is the reviewer's choice.
  const widens = n.subject_kind === "account" || n.subject_kind === "estate";
  const [audience, setAudience] = useState(n.audience.join(", "));
  const parsed = parseAcceptAudience(audience);
  return (
    <div className="border-t border-border-subtle/40 py-3 text-xs first:border-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text">{RELATION_LABEL[n.relation as ClaimRelation] ?? n.relation}</span>
        <span className="break-all text-text-3">
          <Subject n={n} />
        </span>
      </div>
      <div className="mt-1 break-words text-text-2">
        <Value n={n} />
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-text-3">
        {n.origin ? (
          <span>
            read from <span className="text-text-2">{n.author.replace(/^sync:github:/, "")}</span>&rsquo;s context file at{" "}
            <span className="font-mono">{n.anchor?.slice(0, 7)}</span>
            {" "}&mdash; the repo says so itself; nobody has confirmed it
          </span>
        ) : (
          <span>
            proposed by <span className="text-text-2">{by?.credential_name || "an unnamed key"}</span>
            {by?.owner && <> (owner {by.owner})</>} {timeAgo(n.created_at, "compact")}
          </span>
        )}
        {(n.cited_by_count ?? 0) > 0 && <span>· proposed again by {n.cited_by_count} other credential(s)</span>}
        <span>· graph evidence: {n.check ? n.check.state : "not checked yet"}</span>
        <span>· expires {new Date(n.expires_at).toLocaleDateString()}</span>
      </div>
      {n.evidence && n.evidence.length > 0 && (
        <ul className="mt-1 space-y-0.5 text-[11px] text-text-3">
          {n.evidence.map((e) => (
            <li key={`${e.kind}:${e.id}`} className="break-all">
              {e.kind}{" "}
              {e.kind === "asset" ? (
                <Link to="/investigate/assets/$id" params={{ id: e.id }} className="text-teal hover:underline">
                  {e.id}
                </Link>
              ) : e.kind === "finding" ? (
                <Link to="/investigate/findings/$id" params={{ id: e.id }} className="text-teal hover:underline">
                  {e.id}
                </Link>
              ) : (
                <span className="font-mono text-text-2">{e.id}</span>
              )}
            </li>
          ))}
        </ul>
      )}
      {n.body && <p className="mt-1 whitespace-pre-wrap text-[11px] italic text-text-3">&ldquo;{n.body}&rdquo;</p>}
      {n.conflicts && n.conflicts.length > 0 && (
        <div className="mt-2 rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-amber">
          <p className="font-medium">Contradicts {n.conflicts.length === 1 ? "a declared claim" : "declared claims"}</p>
          {n.conflicts.map((c) => (
            <p key={c.id} className="break-words text-text-2">
              <Value n={c} /> <span className="text-text-3">declared by {c.author}</span>
            </p>
          ))}
        </div>
      )}
      {accept.isError && <ErrorNote message={(accept.error as Error).message} />}
      {reject.isError && <ErrorNote message={(reject.error as Error).message} />}
      {widens && (
        <label className="mt-2 block text-[11px] text-text-3">
          Visible to (account ids, or * for every credential; blank for unscoped admins only)
          <input
            value={audience}
            onChange={(e) => setAudience(e.target.value)}
            aria-label="Audience when accepted"
            className="mt-0.5 block w-full max-w-sm rounded border border-border-subtle bg-transparent px-2 py-1 font-mono text-xs text-text"
          />
          <span className={parsed.error ? "text-amber" : ""}>{parsed.error ?? audienceLabel(parsed.audience)}</span>
        </label>
      )}
      <div className="mt-2 flex items-center gap-2">
        <button
          onClick={() =>
            accept.mutate({ id: n.id, contentHash: n.content_hash ?? "", audience: widens ? parsed.audience : undefined })
          }
          disabled={accept.isPending || reject.isPending || (widens && parsed.error !== null)}
          className="rounded border border-teal/50 px-2 py-1 text-teal hover:bg-teal/10 disabled:opacity-50"
        >
          Accept
        </button>
        <ConfirmButton
          label="Reject"
          verb="reject"
          onConfirm={() => reject.mutate(n.id)}
          isPending={reject.isPending}
        />
      </div>
    </div>
  );
}

// Assets agents asked where to fix and nothing answered, over the last week, that
// at least two distinct credentials asked about. Declare opens the form with the
// claim the account's own IaC supports, when there is one.
export function KnowledgeGaps({ onDeclare }: { onDeclare: (g: NoteGap) => void }) {
  const q = useKnowledgeGaps();
  return (
    <Card className="max-w-3xl">
      <h2 className="mb-1 font-display text-sm text-text">Knowledge gaps</h2>
      <p className="mb-3 text-xs text-text-3">
        Assets agents asked about in the last {q.data?.window_days ?? 7} days and found no fix location for, no repo
        declared or observed, counted when at least {q.data?.min_credentials ?? 2} distinct credentials asked.
      </p>
      {q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load gaps: ${(q.error as Error).message}`} />}
      {q.data && !q.data.suggestions_known && (
        <ErrorNote message="The suggested declarations could not be read; a gap without one says nothing about whether one exists." />
      )}
      {q.data?.truncated && <ErrorNote message="Only the first 50 knowledge gaps are shown." />}
      {q.data && q.data.gaps.length === 0 && <p className="text-xs text-text-3">No gaps.</p>}
      {q.data?.gaps.map((g) => (
        <div key={g.subject_id} className="flex items-start justify-between gap-3 border-t border-border-subtle/40 py-2 text-xs first:border-0">
          <div className="min-w-0 space-y-0.5">
            <div className="break-all">
              <Link to="/investigate/assets/$id" params={{ id: g.subject_id }} className="text-teal hover:underline">
                {g.subject_id}
              </Link>
              {g.account && <span className="text-text-3"> · account {g.account}</span>}
            </div>
            <div className="text-[11px] text-text-3">
              {g.lookups} lookups by {g.credentials_at_least ? "at least " : ""}{g.credentials} credentials
              {g.suggestion && (
                <>
                  {" "}
                  · its IaC suggests{" "}
                  <span className="font-mono text-text-2">
                    <Value n={g.suggestion} />
                  </span>
                  ({g.suggestion.coverage})
                </>
              )}
            </div>
          </div>
          <button
            onClick={() => onDeclare(g)}
            className="flex-shrink-0 rounded border border-border-subtle px-2 py-1 text-text-2 hover:border-teal/50 hover:text-teal"
          >
            Declare
          </button>
        </div>
      ))}
    </Card>
  );
}
