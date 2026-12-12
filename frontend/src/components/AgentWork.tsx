import { useState } from "react";
import type { AgentProposal, AgentWorkItem } from "../lib/api";
import {
  useAgentProposals,
  useAgentWorkItems,
  useCancelAgentWork,
  useCreateAgentWork,
  useDecideAgentProposal,
  useIsAdmin,
  useMe,
  useRequestAgentReview,
} from "../lib/queries";
import { Button, ErrorNote, Loading } from "./ui";

// AgentProposals lists the fixes agents proposed that wait for a person. An
// admin approves, denies or sends one back with a reason; approving lets the
// proposing agent carry out exactly this plan once, before the approval
// expires. Nothing runs from this page.
export function AgentProposals() {
  const q = useAgentProposals("pending,changes_requested,approved");
  const isAdmin = useIsAdmin();
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  const items = q.data ?? [];
  return (
    <section aria-label="Agent proposals" className="mb-6">
      <h2 className="mb-2 border-b border-border-subtle pb-2 text-[12px] font-medium text-text">
        Agent proposals <span className="tabular-nums text-text-3">({items.length})</span>
      </h2>
      {items.length === 0 && (
        <p className="text-[11px] text-text-3">
          No agent proposals waiting. An agent proposes a fix over MCP with propose_fix; it waits here for a person.
        </p>
      )}
      <div className="space-y-2">
        {items.map((p) => (
          <ProposalCard key={p.id} proposal={p} isAdmin={isAdmin} />
        ))}
      </div>
    </section>
  );
}

const STATUS_TEXT: Record<string, string> = {
  pending: "Waiting for a decision",
  changes_requested: "Changes requested",
  approved: "Approved, not yet carried out",
  expired: "Approval expired",
};

function ProposalCard({ proposal: p, isAdmin }: { proposal: AgentProposal; isAdmin: boolean }) {
  const decide = useDecideAgentProposal();
  const review = useRequestAgentReview();
  const [reason, setReason] = useState("");
  const [question, setQuestion] = useState("");
  const failed = decide.isError ? decide.error : review.isError ? review.error : null;
  const send = (decision: "approved" | "denied" | "changes_requested") => decide.mutate({ id: p.id, decision, reason });

  return (
    <article className="rounded-lg border border-border-subtle bg-surface p-3">
      <div className="mb-1 flex flex-wrap items-center gap-2 text-[11px] text-text-3">
        <span className="rounded border border-amber/30 bg-amber/10 px-1 py-0.5 font-medium uppercase text-amber">
          {STATUS_TEXT[p.status] ?? p.status}
        </span>
        <span>revision {p.revision}</span>
        <span>· {p.agent}</span>
        <span>· owned by {p.proposed_by}</span>
        {p.destructive && <span className="text-red">· needs care: not restorable from the audit row</span>}
      </div>
      <p className="text-[13px] font-medium text-text">{p.plan}</p>
      <p className="mt-1 whitespace-pre-wrap break-words text-[12px] text-text-2">{p.rationale}</p>
      <p className="mt-1 text-[11px] text-text-3">
        {p.action} on connector {p.connector_id}
        {p.finding_id && <> · finding {p.finding_id}</>}
      </p>
      {p.decision_reason && (
        <p className="mt-1 text-[11px] text-text-3">
          {p.decided_by}: {p.decision_reason}
        </p>
      )}
      {p.status === "approved" && p.approval_expires_at && (
        <p className="mt-1 text-[11px] text-text-3">
          Approved by {p.decided_by}; the agent may carry it out until {new Date(p.approval_expires_at).toLocaleString()}.
        </p>
      )}
      {p.reviews.length > 0 && (
        <ul aria-label="Second opinions" className="mt-2 space-y-1 border-l border-border-subtle pl-2">
          {p.reviews.map((r, i) => (
            <li key={i} className="text-[11px] text-text-2">
              <span className="font-medium">{r.verdict.replace("_", " ")}</span> — {r.reviewer}: {r.notes}
            </li>
          ))}
        </ul>
      )}
      {p.status === "pending" && (
        <div className="mt-2 flex flex-col gap-2">
          {isAdmin && (
            <>
              <textarea
                aria-label="decision reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
                placeholder="Reason (required to deny or ask for changes)"
                className="w-full rounded-lg border border-border-subtle bg-surface px-2 py-1.5 text-[11px] text-text placeholder:text-text-3 focus:border-amber/40 focus:outline-none"
              />
              <div className="flex flex-wrap gap-2">
                <Button variant="primary" disabled={decide.isPending} onClick={() => send("approved")}>
                  Approve
                </Button>
                <Button disabled={decide.isPending || !reason.trim()} onClick={() => send("changes_requested")}>
                  Ask for changes
                </Button>
                <Button variant="danger" disabled={decide.isPending || !reason.trim()} onClick={() => send("denied")}>
                  Deny
                </Button>
              </div>
            </>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <input
              aria-label="review question"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask other agents for a second opinion…"
              className="min-w-[16rem] flex-1 rounded border border-border-subtle bg-surface px-2 py-1 text-[12px] text-text focus:border-teal focus:outline-none"
            />
            <Button
              disabled={review.isPending || !question.trim()}
              onClick={() => review.mutate({ id: p.id, question, assignee: "" }, { onSuccess: () => setQuestion("") })}
            >
              Ask agents
            </Button>
          </div>
        </div>
      )}
      {failed && (
        <p role="alert" className="mt-1 text-[11px] text-red">
          {(failed as Error).message}
        </p>
      )}
    </article>
  );
}

// AgentQueue shows the work handed to agents and lets a person hand an
// investigation of a finding or an asset to them.
export function AgentQueue() {
  const q = useAgentWorkItems("open,claimed");
  const isAdmin = useIsAdmin();
  const cancel = useCancelAgentWork();
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  const items = (q.data ?? []).filter((w) => w.kind !== "proposal_decided");
  return (
    <section aria-label="Agent queue" className="mb-6">
      <h2 className="mb-2 border-b border-border-subtle pb-2 text-[12px] font-medium text-text">
        Agent queue <span className="tabular-nums text-text-3">({items.length})</span>
      </h2>
      <NewWork />
      <ul className="mt-2 space-y-1">
        {items.map((w) => (
          <WorkRow key={w.id} item={w} canCancel={isAdmin} onCancel={() => cancel.mutate(w.id)} />
        ))}
      </ul>
      {cancel.isError && (
        <p role="alert" className="mt-1 text-[11px] text-red">
          {(cancel.error as Error).message}
        </p>
      )}
    </section>
  );
}

function WorkRow({ item: w, canCancel, onCancel }: { item: AgentWorkItem; canCancel: boolean; onCancel: () => void }) {
  return (
    <li className="flex flex-wrap items-center gap-2 rounded border border-border-subtle bg-surface px-2 py-1.5 text-[11px] text-text-2">
      <span className="font-medium text-text">{w.title}</span>
      <span className="text-text-3">
        {w.kind} · {w.status}
        {w.claimed_by && w.status === "claimed" && <> by {w.claimed_by}</>}
        {w.assignee && <> · for {w.assignee}</>}
      </span>
      {canCancel && (
        <Button className="ml-auto" onClick={onCancel}>
          Cancel
        </Button>
      )}
    </li>
  );
}

function NewWork() {
  const create = useCreateAgentWork();
  const me = useMe().data;
  const [subjectKind, setSubjectKind] = useState<"finding" | "asset">("finding");
  const [subjectId, setSubjectId] = useState("");
  const [title, setTitle] = useState("");
  const [instructions, setInstructions] = useState("");
  const [assignee, setAssignee] = useState("");
  if (me?.role !== "admin" && me?.role !== "analyst") return null;
  const submit = () =>
    create.mutate(
      { subjectKind, subjectId, title, instructions, assignee },
      { onSuccess: () => (setSubjectId(""), setTitle(""), setInstructions("")) },
    );
  const input =
    "rounded border border-border-subtle bg-surface px-2 py-1 text-[12px] text-text focus:border-teal focus:outline-none";
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-border-subtle bg-surface p-2.5">
      <div className="flex flex-wrap gap-2">
        <select aria-label="subject kind" value={subjectKind} onChange={(e) => setSubjectKind(e.target.value as "finding" | "asset")} className={input}>
          <option value="finding">Finding</option>
          <option value="asset">Asset</option>
        </select>
        <input aria-label="subject id" value={subjectId} onChange={(e) => setSubjectId(e.target.value)} placeholder="Finding or asset id" className={`${input} flex-1`} />
        <input aria-label="assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Any agent, or identity:<id> / key:<id>" className={`${input} flex-1`} />
      </div>
      <input aria-label="title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What should an agent look into?" className={input} />
      <textarea
        aria-label="instructions"
        value={instructions}
        onChange={(e) => setInstructions(e.target.value)}
        rows={2}
        placeholder="Instructions (optional)"
        className={input}
      />
      <div className="flex items-center gap-2">
        <Button disabled={create.isPending || !subjectId.trim() || !title.trim()} onClick={submit}>
          Hand to agents
        </Button>
        {create.isError && (
          <span role="alert" className="text-[11px] text-red">
            {(create.error as Error).message}
          </span>
        )}
      </div>
    </div>
  );
}
