import { useState, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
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
import { timeAgo } from "../lib/format";
import { Button, ErrorNote, Loading, SeverityBadge } from "./ui";

// AgentProposals lists the fixes agents proposed that wait for a person. An
// admin approves, denies or sends one back with a reason; approving lets the
// proposing agent carry out exactly this plan once, before the approval
// expires. Nothing runs from this page.
export function AgentProposals() {
  const [cursors, setCursors] = useState<string[]>([""]);
  const q = useAgentProposals("pending,changes_requested,approved", cursors[cursors.length - 1]);
  const isAdmin = useIsAdmin();
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  const items = q.data?.items ?? [];
  return (
    <section aria-label="Agent proposals" className="mb-6">
      <h2 className="mb-2 border-b border-border-subtle pb-2 text-[12px] font-medium text-text">
        Agent proposals <span className="tabular-nums text-text-3">({items.length})</span>
      </h2>
      {items.length === 0 && !q.data?.truncated && cursors.length === 1 && (
        <p className="text-[11px] text-text-3">
          No agent proposals waiting. An agent proposes a cloud fix over MCP with propose_fix, or a code fix with
          propose_code_fix; it waits here for a person.
        </p>
      )}
      <div className="space-y-2">
        {items.map((p) => (
          <ProposalCard key={p.id} proposal={p} isAdmin={isAdmin} />
        ))}
      </div>
      <PageControls cursors={cursors} setCursors={setCursors} truncated={q.data?.truncated ?? false} next={q.data?.next_cursor} />
    </section>
  );
}

const STATUS_TEXT: Record<string, string> = {
  pending: "Waiting for a decision",
  changes_requested: "Changes requested",
  approved: "Approved, not yet carried out",
  expired: "Approval expired",
};

// Control and invisible formatting characters (bidi overrides, zero-width
// joiners) can reorder or hide the text around them.
const HIDDEN = /[\p{Cc}\p{Cf}]/gu;

// Name shows an agent-supplied resource name delimited, so it cannot read as
// part of the sentence around it.
function Name({ value }: { value: string }) {
  return <code className="rounded bg-surface-2 px-1 font-mono">{value.replace(HIDDEN, "")}</code>;
}

// HEADLINES say in plain words what an action changes, claiming only what
// the action and its params prove. The executor's plan stays on the card too:
// that exact string is what a person approves.
const HEADLINES: Partial<Record<string, (name: ReactNode, params: Record<string, string>) => ReactNode>> = {
  s3_block_public: (n) => <>Block all public access on bucket {n}</>,
  sg_rule_remove: (n) => <>Remove an ingress rule from security group {n}</>,
  iam_key_disable: (n, params) => (
    <>
      {params.delete_key === "true" ? "Delete" : "Disable"} an access key of IAM user {n}
    </>
  ),
  ec2_stop: (n) => <>Stop EC2 instance {n}</>,
  ec2_start: (n) => <>Start EC2 instance {n}</>,
  gcp_sa_key_disable: (n) => <>Disable a key of service account {n}</>,
  gcp_firewall_remove: (n) => <>Remove firewall rule {n}</>,
  azure_nsg_rule_remove: (n) => <>Remove a rule from network security group {n}</>,
};

function headline(p: AgentProposal): ReactNode {
  if (p.kind === "code_fix") {
    return (
      <>
        Open a PR in <Name value={p.params.repo ?? ""} /> to fix {p.finding_title ? <Name value={p.finding_title} /> : p.params.summary}
      </>
    );
  }
  const make = HEADLINES[p.action];
  return make && p.resource_name ? make(<Name value={p.resource_name} />, p.params) : p.plan;
}

// metaLine is "on <connector> · account <account> · proposed by <agent> · <when>".
// A name that could not be resolved is shown as its id, never left blank.
function metaLine(p: AgentProposal): string {
  const parts = p.kind === "code_fix" ? [] : [`on ${p.connector_name ?? `connector ${p.connector_id}`}`];
  if (p.account_label) parts.push(`account ${p.account_label}`);
  parts.push(`proposed by ${p.display_known && p.agent_name ? p.agent_name : `${p.agent} (owned by ${p.proposed_by})`}`);
  parts.push(timeAgo(p.created_at));
  return parts.join(" · ");
}

// CodeFixBody is what a person reads before approving a code fix: where the
// pull request goes, who reviews it, and what it will change. The repo, path and
// reviewers are Vulngraph's plan; the summary is the agent's own words.
function CodeFixBody({ proposal: p }: { proposal: AgentProposal }) {
  const { path, reviewers, summary, patch_summary: patch } = p.params;
  return (
    <div className="mt-1 space-y-0.5 text-[12px] text-text-2">
      <p>
        <span className="text-text-3">Path: </span>
        {path ? <Name value={path} /> : "the whole repo"}
      </p>
      <p>
        <span className="text-text-3">Reviewers: </span>
        {reviewers ? <Name value={reviewers} /> : "none named by CODEOWNERS"}
      </p>
      {summary && (
        <p>
          <span className="text-text-3">Summary: </span>
          {summary.replace(HIDDEN, "")}
        </p>
      )}
      {patch && <p className="whitespace-pre-wrap break-words text-[11px] text-text-3">{patch.replace(HIDDEN, "")}</p>}
      <p className="text-[11px] text-text-3">
        Approving runs nothing in Vulngraph. It lets the agent open this pull request with its own GitHub access; the
        repository&apos;s own review still applies.
      </p>
    </div>
  );
}

const RATIONALE_COLLAPSE_CHARS = 240;

function Rationale({ text }: { text?: string }) {
  const [open, setOpen] = useState(false);
  if (!text) return null;
  const long = text.length > RATIONALE_COLLAPSE_CHARS || text.split("\n").length > 3;
  return (
    <div className="mt-1">
      <p className={`whitespace-pre-wrap break-words text-[12px] text-text-2 ${long && !open ? "line-clamp-3" : ""}`}>{text}</p>
      {long && (
        <button type="button" className="text-[11px] text-teal hover:underline" onClick={() => setOpen(!open)}>
          {open ? "Show less" : "Show more"}
        </button>
      )}
    </div>
  );
}

function FindingChip({ proposal: p }: { proposal: AgentProposal }) {
  return (
    <Link
      to="/investigate/findings/$id"
      params={{ id: p.finding_id }}
      className="mt-1.5 inline-flex max-w-full items-center gap-1.5 rounded border border-border-subtle px-1.5 py-0.5 text-[11px] text-teal hover:underline"
    >
      {p.finding_severity && <SeverityBadge severity={p.finding_severity} />}
      <span className="truncate">{p.finding_title ?? `finding ${p.finding_id}`}</span>
    </Link>
  );
}

function Details({ proposal: p }: { proposal: AgentProposal }) {
  const rows: [string, string][] = [
    ["Proposal", p.id],
    ["Kind", p.kind],
    ["Credential", p.agent],
    ["Owned by", p.proposed_by],
    ["Action", p.action],
    ["Connector", p.connector_id],
    ["Finding", p.finding_id],
    ["Account", p.account_id ?? ""],
    ["Params", Object.keys(p.params).length > 0 ? JSON.stringify(p.params) : ""],
  ];
  return (
    <details className="mt-2 text-[11px] text-text-3">
      <summary className="cursor-pointer select-none">Details</summary>
      <dl className="mt-1 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5">
        {rows
          .filter(([, v]) => v !== "")
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt>{k}</dt>
              <dd className="break-all font-mono text-text-2">{v}</dd>
            </div>
          ))}
      </dl>
    </details>
  );
}

function ProposalCard({ proposal: p, isAdmin }: { proposal: AgentProposal; isAdmin: boolean }) {
  const decide = useDecideAgentProposal();
  const review = useRequestAgentReview();
  const [reason, setReason] = useState("");
  const [question, setQuestion] = useState("");
  const failed = decide.isError ? decide.error : review.isError ? review.error : null;
  const send = (decision: "approved" | "denied" | "changes_requested") => decide.mutate({ id: p.id, decision, reason });
  const title = headline(p);
  const plainHeadline = typeof title === "string";

  return (
    <article className="rounded-lg border border-border-subtle bg-surface p-3">
      <div className="mb-1 flex flex-wrap items-center gap-2 text-[11px] text-text-3">
        <span className="rounded border border-amber/30 bg-amber/10 px-1 py-0.5 font-medium uppercase text-amber">
          {STATUS_TEXT[p.status] ?? p.status}
        </span>
        <span>revision {p.revision}</span>
        {p.destructive && <span className="text-red">needs care: not restorable from the audit row</span>}
      </div>
      <p className="text-[13px] font-medium text-text">{title}</p>
      {p.kind === "code_fix" ? (
        <CodeFixBody proposal={p} />
      ) : (
        !plainHeadline && (
          <p className="mt-0.5 text-[11px] text-text-3">
            <span>Exact plan: </span>
            <span className="text-text-2">{p.plan}</span>
          </p>
        )
      )}
      <p className="mt-1 text-[11px] text-text-3">{metaLine(p)}</p>
      {p.finding_id && <FindingChip proposal={p} />}
      <Rationale text={p.rationale} />
      {p.decision_reason && (
        <p className="mt-1 text-[11px] text-text-3">
          {p.decided_by}: {p.decision_reason}
        </p>
      )}
      {p.status === "approved" && p.approval_expires_at && (
        <p className="mt-1 text-[11px] text-text-3">
          Approved by {p.decided_by}; the agent may{" "}
          {p.kind === "code_fix" ? "open the pull request and link it" : "carry it out"} until{" "}
          {new Date(p.approval_expires_at).toLocaleString()}.
        </p>
      )}
      <Details proposal={p} />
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
  const [cursors, setCursors] = useState<string[]>([""]);
  const q = useAgentWorkItems("open,claimed", cursors[cursors.length - 1]);
  const isAdmin = useIsAdmin();
  const cancel = useCancelAgentWork();
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  const items = (q.data?.items ?? []).filter((w) => w.kind !== "proposal_decided");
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
      <PageControls cursors={cursors} setCursors={setCursors} truncated={q.data?.truncated ?? false} next={q.data?.next_cursor} />
      {cancel.isError && (
        <p role="alert" className="mt-1 text-[11px] text-red">
          {(cancel.error as Error).message}
        </p>
      )}
    </section>
  );
}

function PageControls({ cursors, setCursors, truncated, next }: {
  cursors: string[]; setCursors: (cursors: string[]) => void; truncated: boolean; next?: string;
}) {
  if (!truncated && cursors.length === 1) return null;
  return (
    <div className="mt-2 flex items-center gap-2 text-[11px] text-text-3">
      {truncated && <span>More items are available.</span>}
      {cursors.length > 1 && <Button onClick={() => setCursors(cursors.slice(0, -1))}>Previous</Button>}
      {truncated && next && <Button onClick={() => setCursors([...cursors, next])}>Next</Button>}
    </div>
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
