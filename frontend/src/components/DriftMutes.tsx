import { useState } from "react";
import { useCreateDriftMute, useDeleteDriftMute, useDriftMutePreview, useDriftMutes } from "../lib/queries";
import type { DriftGroup, DriftMute, DriftMuteRequest } from "../lib/api";
import { formatDateTime } from "../lib/format";
import { Button, ErrorNote } from "./ui";

// What a mute hides, in words.
export function muteScope(m: Pick<DriftMute, "kind" | "asset_type" | "provider" | "account_id" | "region" | "name_pattern">): string {
  const parts = [m.name_pattern ? `${m.name_pattern} ${m.asset_type}` : `every ${m.asset_type}`];
  if (m.kind) parts.push(m.kind.replace("_", " "));
  if (m.provider) parts.push(m.provider);
  if (m.account_id) parts.push(`acct ${m.account_id}`);
  if (m.region) parts.push(m.region);
  return parts.join(" · ");
}

type Scope = "group" | "type_account" | "type";

// Every rule expires: at most a year, 30 days unless chosen otherwise.
const EXPIRY_DAYS = ["7", "30", "90", "365"];

// HideForm builds a mute from a group: just this row's names there, the
// whole type in the account, or (never for new exposures) the whole type.
// It says how many current changes the rule would hide before it is made.
export function HideForm({ group, since, onDone }: { group: DriftGroup; since: string; onDone: () => void }) {
  const [scope, setScope] = useState<Scope>("group");
  const [pattern, setPattern] = useState(group.mute_pattern);
  const [days, setDays] = useState("30");
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const create = useCreateDriftMute();
  const exposure = group.kind === "new_exposure";
  const kindWord = group.kind.replace("_", " ");

  const req: DriftMuteRequest =
    scope === "group"
      ? { asset_type: group.asset_type, kind: group.kind, provider: group.provider, account_id: group.account_id, region: group.region, name_pattern: pattern }
      : scope === "type_account"
        ? { asset_type: group.asset_type, kind: group.kind, provider: group.provider, account_id: group.account_id }
        : { asset_type: group.asset_type, kind: group.kind };
  const preview = useDriftMutePreview(since, req);
  const blocked = exposure && !confirmed;
  const submit = () => {
    const expires = new Date(Date.now() + Number(days) * 24 * 3600 * 1000).toISOString();
    create.mutate({ ...req, reason, expires_at: expires, ...(exposure ? { confirm_exposure: confirmed } : {}) }, { onSuccess: onDone });
  };
  return (
    <div role="dialog" aria-label="Hide changes" className="glass mb-3 rounded-xl p-4">
      <div className="mb-2 text-[13px] font-medium text-text">Hide changes from the Drift view</div>
      <p className="mb-3 text-[11px] text-text-3">
        Hiding only declutters this page. Findings, scores and alerts are untouched, and the page keeps counting what is hidden.
        {!exposure && " A new exposure of these assets still shows."}
      </p>
      <div className="mb-3 space-y-1.5 text-[12px] text-text-2">
        <label className="flex items-center gap-2">
          <input type="radio" name="scope" checked={scope === "group"} onChange={() => setScope("group")} />
          {group.count === 1 ? "Only" : "Names like"}
          <input aria-label="Name pattern" value={pattern} onChange={(e) => setPattern(e.target.value)} className="graph-input w-72 py-0.5 font-mono text-[12px]" disabled={scope !== "group"} />
          <span className="text-text-3">in {group.account_id || "any account"}{group.region ? ` · ${group.region}` : ""}</span>
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" name="scope" checked={scope === "type_account"} onChange={() => setScope("type_account")} />
          Every {group.asset_type} {kindWord} in {group.account_id || "this account"}
        </label>
        {!exposure && (
          <label className="flex items-center gap-2">
            <input type="radio" name="scope" checked={scope === "type"} onChange={() => setScope("type")} />
            Every {group.asset_type} {kindWord}, everywhere
          </label>
        )}
      </div>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-[12px] text-text-2">
        <label className="flex items-center gap-2">
          Expires in
          <select aria-label="Expires" value={days} onChange={(e) => setDays(e.target.value)} className="graph-input py-0.5 text-[12px]">
            {EXPIRY_DAYS.map((d) => <option key={d} value={d}>{d} days</option>)}
          </select>
        </label>
        <input aria-label="Reason" placeholder="Why these are routine (optional)" value={reason} onChange={(e) => setReason(e.target.value)} className="graph-input w-80 py-0.5 text-[12px]" />
      </div>
      <div className="text-[11px] text-text-3">
        Will hide <span className="font-mono text-text-2">{muteScope({ ...req, kind: req.kind ?? "", provider: req.provider ?? "", account_id: req.account_id ?? "", region: req.region ?? "", name_pattern: req.name_pattern ?? "" })}</span>
        {": "}
        <span className="font-medium text-text-2" aria-label="Changes the rule matches">
          {preview.isError ? "count unavailable" : preview.data ? `${preview.data.complete ? "" : "≥ "}${preview.data.matches.toLocaleString()} change${preview.data.matches !== 1 ? "s" : ""} in the last ${preview.data.since}` : "counting…"}
        </span>
      </div>
      {exposure && (
        <label className="mt-2 flex items-center gap-2 text-[12px] text-red">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          I understand this hides assets becoming internet-reachable from this page.
        </label>
      )}
      {create.isError && <div className="mt-2"><ErrorNote message={create.error instanceof Error ? create.error.message : "Could not save the rule."} /></div>}
      <div className="mt-3 flex gap-2">
        <Button variant="primary" onClick={submit} disabled={create.isPending || blocked}>Hide</Button>
        <Button onClick={onDone}>Cancel</Button>
      </div>
    </div>
  );
}

// HiddenPanel lists the mute rules, what each hides under the page's filters
// (the same count as the header's Hidden), and lets an admin remove one.
export function HiddenPanel({ hits, canEdit }: { hits: Map<string, number>; canEdit: boolean }) {
  const mutes = useDriftMutes();
  const del = useDeleteDriftMute();
  if (mutes.isError) return <ErrorNote message="Could not load the hide rules." />;
  const list = mutes.data?.mutes ?? [];
  return (
    <div className="glass mb-3 rounded-xl p-3" aria-label="Hidden rules">
      {list.length === 0 && <div className="text-[12px] text-text-3">No hide rules. Use “Hide…” on a row to stop seeing routine churn.</div>}
      {list.length > 0 && (
        <table className="w-full text-[12px]">
          <thead>
            <tr className="text-left text-[11px] uppercase tracking-wider text-text-3">
              <th className="py-1 pr-2 font-medium">Hides</th>
              <th className="py-1 pr-2 text-right font-medium" title="Changes this rule hides under the current filters">Hidden now</th>
              <th className="py-1 pr-2 font-medium">Reason</th>
              <th className="py-1 pr-2 font-medium">By</th>
              <th className="py-1 pr-2 font-medium">Expires</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((m) => (
              <tr key={m.id} className={`border-t border-border/60 ${m.expired ? "opacity-50" : ""}`}>
                <td className="py-1 pr-2 font-mono text-text-2">{muteScope(m)}</td>
                <td className="py-1 pr-2 text-right tabular-nums text-text-2">{m.expired ? "—" : (hits.get(m.id) ?? 0).toLocaleString()}</td>
                <td className="py-1 pr-2 text-text-3">{m.reason || "—"}</td>
                <td className="py-1 pr-2 text-text-3">{m.created_by}</td>
                <td className="py-1 pr-2 text-text-3">{m.expired ? "expired" : formatDateTime(m.expires_at)}</td>
                <td className="py-1 text-right">
                  {canEdit && (
                    <button className="rounded px-1.5 py-0.5 text-[11px] text-text-3 hover:bg-surface-3 hover:text-text" onClick={() => del.mutate(m.id)} disabled={del.isPending}>
                      Remove
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
