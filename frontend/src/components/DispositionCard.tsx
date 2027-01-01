import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, errorMessage } from "../lib/api";
import { useIsAdmin } from "../lib/queries";

export interface Disposition {
  kind: "suppress" | "accept_risk" | "compliance_exception";
  reason: string;
  days: number;
  finding_id?: string;
  finding_ids?: string[];
  cluster_key?: string;
  action_class?: string;
  plan_digest?: string;
  control_id?: string;
  check_id?: string;
  resource_id?: string;
  title?: string;
  applied?: boolean;
}

export function isDisposition(value: unknown): value is Disposition {
  if (!value || typeof value !== "object") return false;
  const d = value as Record<string, unknown>;
  const nonempty = (v: unknown) => typeof v === "string" && !!v.trim();
  if (!nonempty(d.reason) || !Number.isInteger(d.days) || (d.days as number) < 1 || (d.days as number) > 90) return false;
  if ((d.title !== undefined && typeof d.title !== "string") || (d.applied !== undefined && typeof d.applied !== "boolean")) return false;
  if (d.kind === "suppress") return nonempty(d.finding_id);
  if (d.kind === "accept_risk") return Array.isArray(d.finding_ids) && d.finding_ids.length > 0 && d.finding_ids.every(nonempty) && nonempty(d.cluster_key) && nonempty(d.action_class) && nonempty(d.plan_digest);
  return d.kind === "compliance_exception" && nonempty(d.control_id) && nonempty(d.check_id) && nonempty(d.resource_id);
}

export function DispositionCard({ draft, onApplied }: { draft: Disposition; onApplied: (reason: string, days: number) => void }) {
  const admin = useIsAdmin();
  const qc = useQueryClient();
  const [reason, setReason] = useState(draft.reason);
  const [days, setDays] = useState(draft.days);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const label = draft.kind === "suppress" ? "Suppress Finding" : draft.kind === "accept_risk" ? "Accept Risk Verdict" : "Compliance Exception";
  const target = draft.kind === "suppress" ? draft.finding_id : draft.kind === "accept_risk" ? draft.finding_ids?.join(", ") : `${draft.control_id} · ${draft.check_id} · ${draft.resource_id}`;

  async function apply() {
    if (!admin || pending || !reason.trim() || draft.applied) return;
    setPending(true); setError("");
    const expires_at = new Date(Date.now() + days * 86400000).toISOString();
    try {
      if (draft.kind === "suppress") await api.post(`/api/findings/${encodeURIComponent(draft.finding_id!)}/suppress`, { reason: reason.trim(), expires_at });
      else if (draft.kind === "accept_risk") await api.post("/api/queue/resolve", { finding_ids: draft.finding_ids, cluster_key: draft.cluster_key, action_class: draft.action_class, plan_digest: draft.plan_digest, verdict: "risk_accepted", note: reason.trim() });
      else await api.post("/api/compliance/exceptions", { control_id: draft.control_id, check_id: draft.check_id, resource_id: draft.resource_id, reason: reason.trim(), expires_at });
      onApplied(reason.trim(), days);
      void Promise.all(["findings", "finding", "finding-summary", "finding-clusters", "queue", "decisions", "compliance", "suppressions"].map((key) => qc.invalidateQueries({ queryKey: [key] })));
    } catch (err) { setError(errorMessage(err)); }
    finally { setPending(false); }
  }
  return <div className="w-full rounded border border-amber/30 bg-amber/5 p-3 text-[12px] text-text-2 space-y-2">
    <div className="font-semibold text-amber">{label} · {draft.applied ? "Applied ✓" : "Draft — review before applying"}</div>
    {draft.title && <div className="font-medium">{draft.title}</div>}
    <div className="break-all">{target}</div>
    {draft.kind === "accept_risk" && <div className="break-all">Action: {draft.action_class} · Plan: {draft.plan_digest}</div>}
    {!draft.applied && <>
      <label className="block">Reason / Rationale<textarea aria-label="Reason / Rationale" value={reason} onChange={(e) => setReason(e.target.value)} className="mt-1 w-full rounded border border-border-subtle bg-surface-3 p-2 text-text" rows={3} /></label>
      {draft.kind !== "accept_risk" && <label>Expiry <select aria-label="Expiry" value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded border border-border-subtle bg-surface-3 p-1 text-text">{![7,14,30,90].includes(days) && <option value={days}>{days}d</option>}{[7,14,30,90].map((n) => <option key={n} value={n}>{n}d</option>)}</select></label>}
      {admin ? <button onClick={() => void apply()} disabled={pending || !reason.trim()} className="block rounded border border-teal/30 bg-teal/10 px-3 py-1 text-teal disabled:opacity-40">{pending ? "Applying…" : "Confirm & Apply"}</button> : <div>Admin role required to apply</div>}
      {error && <div role="alert" className="text-red">{error}</div>}
    </>}
    {draft.applied && <div>Reason: {draft.reason}{draft.kind !== "accept_risk" && ` · Expiry: ${draft.days}d`}</div>}
    {draft.applied && (draft.kind === "suppress"
      ? <Link to="/investigate/findings/$id" params={{ id: draft.finding_id! }} className="text-teal underline">View finding →</Link>
      : <Link to={draft.kind === "accept_risk" ? "/decisions" : "/compliance"} className="text-teal underline">View {draft.kind === "accept_risk" ? "decisions" : "compliance"} →</Link>)}
  </div>;
}
