import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import type { Note, NoteGap } from "../lib/api";
import { useAddClaim, useClaims, useDeleteNote, useIsAdmin, useMe } from "../lib/queries";
import { Card, Empty, ErrorNote, Loading } from "../components/ui";
import { ConfirmButton, FormActions, FormField, SuccessNote } from "../components/form";
import { ClaimSuggestions } from "./KnowledgeSuggestions";
import { AgentProposals, FileLeads, KnowledgeGaps } from "./KnowledgeProposals";
import { ContextRepos } from "./KnowledgeRepos";
import { KnowledgeTransfer } from "./KnowledgeTransfer";
import { SkillsSection } from "./Skills";
import { ExpiryPicker } from "../components/SuppressionExpiry";
import { EstateContextControlRoom } from "../components/EstateContextControlRoom";
import { expiryAfterDays, expiryBounds, expiryToISO } from "../lib/expiry";
import { timeAgo } from "../lib/format";
import {
  CLAIM_RELATIONS,
  EMPTY_CLAIM_FORM,
  RELATION_LABEL,
  TRACKER_SYSTEMS,
  audienceLabel,
  audienceOf,
  audienceSummary,
  buildClaimRequest,
  gapPrefill,
  isOverdue,
  subjectKindsFor,
  validateClaim,
  valueParts,
  type ClaimForm,
  type ClaimRelation,
} from "../lib/claims";

export type KnowledgeTab = "declared" | "proposals" | "skills";

// Rendered as the Knowledge & Skills console inside Settings. Reads are open to
// any signed-in user; declaring and deleting are admin-only, like notes.
// Organised into 3 focused internal tabs: Declared, Proposals & Leads, and Skills.
export function KnowledgeSection({ initialTab = "declared", onTabChange }: { initialTab?: string; onTabChange?: (tab: string) => void } = {}) {
  const isAdmin = useIsAdmin();
  const { isLoading: meLoading } = useMe();
  const q = useClaims();
  const rows = q.data?.pages.flatMap((p) => p.items);
  // A gap's Declare button remounts the form with its fields filled in.
  const [prefill, setPrefill] = useState<{ seq: number; form: Partial<ClaimForm> }>({ seq: 0, form: {} });

  const normalizeTab = (t?: string): KnowledgeTab => {
    if (t === "skills" || t === "skill") return "skills";
    if (t === "proposals" || t === "leads" || t === "proposal" || t === "lead") return "proposals";
    return "declared";
  };

  const [activeTab, setActiveTab] = useState<KnowledgeTab>(() => normalizeTab(initialTab));
  const [declareRequest, setDeclareRequest] = useState(0);

  useEffect(() => {
    setActiveTab(normalizeTab(initialTab));
  }, [initialTab]);

  useEffect(() => {
    if (declareRequest && activeTab === "declared") document.getElementById("declare-claim")?.scrollIntoView?.({ block: "start" });
  }, [declareRequest, activeTab]);

  const declareFor = (g: NoteGap) => {
    setPrefill((p) => ({ seq: p.seq + 1, form: gapPrefill(g) }));
    setActiveTab("declared");
    onTabChange?.("declared");
  };

  return (
    <div className="space-y-4">
      <EstateContextControlRoom onDeclare={() => { setActiveTab("declared"); setDeclareRequest((n) => n + 1); onTabChange?.("declared"); }} />
      {/* Console tabs */}
      <div role="tablist" aria-label="Knowledge & Skills tabs" className="-mx-1 mb-2 flex gap-1 border-b border-border-subtle">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "declared"}
          onClick={() => { setActiveTab("declared"); onTabChange?.("declared"); }}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "declared"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Declared
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "proposals"}
          onClick={() => { setActiveTab("proposals"); onTabChange?.("proposals"); }}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "proposals"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Proposals & Leads
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "skills"}
          onClick={() => { setActiveTab("skills"); onTabChange?.("skills"); }}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === "skills"
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Skills
        </button>
      </div>

      {activeTab === "declared" && (
        <div className="space-y-4">
          <p className="text-xs text-text-3">
            Facts agents cannot observe: where an asset deploys from, who is accountable, the runbook, a ground rule.
            Assistants receive them with a label saying how far to rely on them. They never change a score or silence a
            finding.
          </p>
          {q.isLoading && <Loading />}
          {q.error && <ErrorNote message={`Could not load claims: ${(q.error as Error).message}`} />}
          {rows && rows.length === 0 && !q.error && <Empty message="No claims declared yet." />}
          {rows && rows.length > 0 && (
            <div className="glass overflow-hidden rounded-xl">
              {rows.map((n) => (
                <ClaimRow key={n.id} claim={n} isAdmin={isAdmin} />
              ))}
            </div>
          )}
          {q.hasNextPage && (
            <div className="flex items-center gap-2 text-[11px] text-text-3">
              <span>Showing {rows?.length} claims; more exist.</span>
              <button
                onClick={() => q.fetchNextPage()}
                disabled={q.isFetchingNextPage}
                className="rounded border border-border-subtle px-2 py-1 text-text-2 hover:border-teal/50 hover:text-teal disabled:opacity-50"
              >
                {q.isFetchingNextPage ? "Loading…" : "Load more"}
              </button>
            </div>
          )}
          {isAdmin && <KnowledgeTransfer />}
          {isAdmin && <div id="declare-claim"><DeclareClaim key={prefill.seq} prefill={prefill.form} /></div>}
        </div>
      )}

      {activeTab === "proposals" && (
        <div className="space-y-4">
          <p className="text-xs text-text-3">
            Leads and suggested claims discovered by agents or extracted from repository context.
            Admins can inspect evidence, resolve conflicts, and accept them as verified ground rules.
          </p>
          {isAdmin && (
            <>
              <AgentProposals />
              <FileLeads />
              <ContextRepos />
              <KnowledgeGaps onDeclare={declareFor} />
              <ClaimSuggestions />
            </>
          )}
          {!meLoading && !isAdmin && (
            <Empty message="Admin access required to view agent proposals and leads." />
          )}
        </div>
      )}

      {activeTab === "skills" && (
        <div className="space-y-4">
          <SkillsSection />
        </div>
      )}
    </div>
  );
}

function SubjectCell({ claim: n }: { claim: Note }) {
  if (n.subject_kind === "estate") return <span>estate</span>;
  if (n.subject_kind === "account") return <span>account {n.subject_id}</span>;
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

function ClaimRow({ claim: n, isAdmin }: { claim: Note; isAdmin: boolean }) {
  const del = useDeleteNote();
  const overdue = isOverdue(n.verify_by);
  return (
    <div className="flex items-start justify-between gap-3 border-b border-border-subtle/40 px-4 py-3 last:border-0">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-medium text-text">{RELATION_LABEL[n.relation as ClaimRelation] ?? n.relation}</span>
          <span className="break-all text-text-3">
            <SubjectCell claim={n} />
          </span>
        </div>
        <div className="break-words text-xs text-text-2">
          {valueParts(n).map((p) => (
            <span key={p.label} className="mr-3">
              <span className="text-text-3">{p.label} </span>
              {p.href ? (
                <a href={p.href} rel="noopener noreferrer" target="_blank" className="text-teal hover:underline">
                  {p.text}
                </a>
              ) : (
                <span className="whitespace-pre-wrap font-mono">{p.text}</span>
              )}
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-text-3">
          <span>visible to: {audienceLabel(n.audience)}</span>
          <span>
            · verify by {n.verify_by ? new Date(n.verify_by).toLocaleDateString() : "n/a"}
          </span>
          {overdue && (
            <span className="rounded border border-amber/30 bg-amber/10 px-1 py-0.5 font-medium uppercase text-amber">
              overdue
            </span>
          )}
          <span>
            · declared by {n.author} {timeAgo(n.created_at, "compact")}
          </span>
          {n.origin && <span>· read from the repo's context file at {n.anchor?.slice(0, 7)}</span>}
        </div>
        {del.isError && <ErrorNote message={(del.error as Error).message} />}
      </div>
      {isAdmin && (
        <ConfirmButton
          className="flex-shrink-0"
          label="delete"
          verb="delete"
          onConfirm={() => del.mutate(n.id)}
          isPending={del.isPending}
        />
      )}
    </div>
  );
}

function DeclareClaim({ prefill }: { prefill: Partial<ClaimForm> }) {
  const add = useAddClaim();
  const [form, setForm] = useState<ClaimForm>({ ...EMPTY_CLAIM_FORM, ...prefill });
  const [expiry, setExpiry] = useState(() => expiryBounds().max);
  const [verifyBy, setVerifyBy] = useState(() => expiryAfterDays(90));
  const [submitted, setSubmitted] = useState(false);
  const [done, setDone] = useState(false);

  const errors = submitted ? validateClaim(form) : {};
  const set = <K extends keyof ClaimForm>(k: K, v: ClaimForm[K]) => setForm((f) => ({ ...f, [k]: v }));
  const kinds = subjectKindsFor(form.relation);
  const text = (k: keyof ClaimForm, label: string, extra: { placeholder?: string; help?: string } = {}) => (
    <FormField
      label={label}
      type="text"
      value={form[k] as string}
      error={errors[k]}
      onChange={(e) => set(k, e.target.value as never)}
      {...extra}
    />
  );

  function changeRelation(relation: ClaimRelation) {
    setForm((f) => {
      const allowed = subjectKindsFor(relation);
      return allowed.includes(f.subjectKind) ? { ...f, relation } : { ...f, relation, subjectKind: allowed[0], subjectId: "" };
    });
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitted(true);
    setDone(false);
    if (Object.keys(validateClaim(form)).length > 0) return;
    add.mutate(buildClaimRequest(form, expiryToISO(expiry), expiryToISO(verifyBy)), {
      onSuccess: () => {
        setForm({ ...EMPTY_CLAIM_FORM, relation: form.relation, subjectKind: form.subjectKind });
        setSubmitted(false);
        setDone(true);
      },
    });
  }

  return (
    <Card className="max-w-md">
      <h2 className="mb-3 font-display text-sm text-text">Declare a claim</h2>
      <form onSubmit={submit} className="space-y-3" noValidate>
        <FormField
          as="select"
          label="Relation"
          value={form.relation}
          onChange={(e) => changeRelation(e.target.value as ClaimRelation)}
        >
          {CLAIM_RELATIONS.map((r) => (
            <option key={r} value={r}>
              {RELATION_LABEL[r]}
            </option>
          ))}
        </FormField>
        <FormField
          as="select"
          label="Subject"
          value={form.subjectKind}
          onChange={(e) => setForm((f) => ({ ...f, subjectKind: e.target.value as ClaimForm["subjectKind"], subjectId: "" }))}
        >
          {kinds.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </FormField>
        {form.subjectKind !== "estate" &&
          text("subjectId", form.subjectKind === "account" ? "Account id" : "Asset id", {
            placeholder: form.subjectKind === "account" ? "e.g. 123456789012" : "the asset id from its page",
          })}

        {(form.relation === "deploys_from" || form.relation === "module_source") && (
          <>
            {text("repo", "Repo", { placeholder: "owner/name" })}
            {text("path", "Path (optional)", { placeholder: "relative to the repo, e.g. infra/prod" })}
            {text("ref", "Ref (optional)", { placeholder: "e.g. main" })}
          </>
        )}
        {form.relation === "accountable_team" && text("team", "Team")}
        {form.relation === "reviewers" && text("teams", "Teams", { help: "1 to 10 teams, comma separated." })}
        {form.relation === "runbook" && text("url", "Runbook URL", { placeholder: "https://…" })}
        {form.relation === "tracker" && (
          <>
            <FormField
              as="select"
              label="System"
              value={form.system}
              onChange={(e) => set("system", e.target.value as ClaimForm["system"])}
            >
              {TRACKER_SYSTEMS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </FormField>
            {text("key", "Key", { placeholder: "e.g. OPS-123" })}
          </>
        )}
        {form.relation === "escalation" && text("channel", "Channel", { placeholder: "e.g. #sec-oncall" })}
        {form.relation === "ground_rule" && (
          <FormField
            as="textarea"
            label="Rule"
            value={form.text}
            error={errors.text}
            help={`${form.text.trim().length}/500`}
            onChange={(e) => set("text", e.target.value)}
          />
        )}

        <FormField
          as="select"
          label="Audience"
          value={form.audienceMode}
          onChange={(e) => set("audienceMode", e.target.value as ClaimForm["audienceMode"])}
        >
          <option value="none">Unscoped admins only</option>
          <option value="all">Every credential</option>
          <option value="accounts">Specific accounts</option>
        </FormField>
        {form.audienceMode === "accounts" &&
          text("audienceAccounts", "Accounts", { help: "Account ids, comma separated." })}
        <p className="text-xs text-text-3">Visible to: {audienceSummary(audienceOf(form))}</p>

        <div className="flex flex-wrap gap-4">
          <ExpiryPicker value={verifyBy} onChange={setVerifyBy} label="verify by" ariaLabel="verify by" />
          <ExpiryPicker value={expiry} onChange={setExpiry} label="expires" ariaLabel="claim expiry" />
        </div>
        {verifyBy > expiry && <p className="text-xs text-red">verify_by must be at or before the expiry</p>}

        {add.isError && <ErrorNote message={(add.error as Error).message} />}
        {done && <SuccessNote message="Claim declared." />}
        <FormActions submitLabel="Declare claim" isPending={add.isPending} disabled={verifyBy > expiry} />
      </form>
    </Card>
  );
}
