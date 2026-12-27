import React, { useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { useDriftView, type DriftViewParams } from "../lib/queries";
import type { DriftEventRecord as DriftEvent, DriftGroup, DriftViewEvent } from "../lib/api";
import { scoreTone, timeAgo } from "../lib/format";
import { findingsListSearch } from "../lib/findingLinks";
import { ErrorNote } from "./ui";

// Real kinds are new_asset|new_exposure|removed_exposure|changed
// (internal/app/asset/drift.go).
export const KIND_CONFIG: Record<string, { label: string; color: string; bg: string; icon: string }> = {
  new_asset:        { label: "First seen",        color: "text-teal",    bg: "bg-teal/10",    icon: "+" },
  new_exposure:     { label: "Now exposed",       color: "text-red",     bg: "bg-red/10",     icon: "⚠" },
  removed_exposure: { label: "No longer exposed", color: "text-emerald", bg: "bg-emerald/10", icon: "✓" },
  changed:          { label: "Changed",           color: "text-amber",   bg: "bg-amber/10",   icon: "~" },
};

// A changed event whose old name was a placeholder (the id): the first name
// read, not a rename to confirm.
const FIRST_RECORDED = { label: "Name recorded", color: "text-text-2", bg: "bg-surface-3", icon: "+" };

function KindBadge({ kind, firstRecorded }: { kind: string; firstRecorded?: boolean }) {
  const cfg = firstRecorded ? FIRST_RECORDED : KIND_CONFIG[kind] ?? KIND_CONFIG.new_asset;
  return (
    <span className={`inline-block whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-semibold ${cfg.color} ${cfg.bg}`}>
      {cfg.icon} {cfg.label}
    </span>
  );
}

// Risk is the worst open finding's score; a number alone read as a count.
function RiskCell({ score, unknown, total }: { score: number; unknown: number; total: number }) {
  if (unknown === total) return <span className="text-[11px] text-amber" title="No member's score was read">risk ?</span>;
  if (score === 0 && unknown === 0) return <span className="text-[11px] text-text-3">—</span>;
  return (
    <span className={`whitespace-nowrap text-[11px] font-semibold tabular-nums ${scoreTone(score)}`} title={unknown > 0 ? `${unknown} member(s) unscored: at least this` : "Worst open-finding score"}>
      risk {score}{unknown > 0 ? "+" : ""}
    </span>
  );
}

function FindingsCell({ count, unknown, total, reason, onOpen }: { count: number; unknown: number; total: number; reason?: string; onOpen?: (e: React.MouseEvent) => void }) {
  if (unknown === total) {
    return <span className="text-[11px] text-amber" title={reason || "The findings lookup failed"}>Findings unknown</span>;
  }
  const atLeast = unknown > 0 ? "+" : "";
  if (count === 0) {
    return <span className="text-[11px] text-text-3" title={unknown > 0 ? `${unknown} member(s) unread` : undefined}>{unknown > 0 ? "0+ findings" : "No findings"}</span>;
  }
  const label = `${count}${atLeast} finding${count !== 1 ? "s" : ""}`;
  return onOpen ? (
    <button onClick={onOpen} className="rounded bg-red/10 px-1.5 py-0.5 text-[11px] font-medium text-red hover:bg-red/20" title="View findings for this asset">
      {label} →
    </button>
  ) : (
    <span className="rounded bg-red/10 px-1.5 py-0.5 text-[11px] font-medium text-red">{label}</span>
  );
}

function Where({ provider, account, region }: { provider: string; account: string; region?: string }) {
  return (
    <span className="text-[11px] text-text-3">
      <span className="uppercase">{provider}</span>
      {account && <> · <span className="font-mono" title="Account">{account}</span></>}
      {region && <> · {region}</>}
    </span>
  );
}

function fieldLabel(f: string): string {
  const labels: Record<string, string> = { public_ip: "Public IP", private_ip: "Private IP", name: "Name", image_tag: "Image tag", "public_ip,name": "Public IP and name" };
  return labels[f] ?? f;
}

// EventRow is one change in a compact table row; its why is one line with
// the whole text on hover.
export function EventRow({ ev, onOpenAsset, nested, onHide }: { ev: DriftEvent | DriftViewEvent; onOpenAsset: (id: string) => void; nested?: boolean; onHide?: () => void }) {
  const navigate = useNavigate();
  const hiddenBy = "hidden_by" in ev ? ev.hidden_by : undefined;
  const open = (e: React.SyntheticEvent) => { e.preventDefault(); onOpenAsset(ev.asset_id); };
  return (
    <tr
      className={`cursor-pointer border-t border-border/60 hover:bg-surface-2 ${hiddenBy ? "opacity-60" : ""} ${nested ? "bg-surface/40" : ""}`}
      onClick={open}
      onKeyDown={(e) => { if (e.key === "Enter") open(e); }}
      tabIndex={0}
    >
      <td className={`py-1.5 pr-2 align-top ${nested ? "pl-8" : "pl-3"}`}><KindBadge kind={ev.kind} firstRecorded={ev.first_recorded} /></td>
      <td className="max-w-0 py-1.5 pr-2 align-top">
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate text-[13px] font-medium text-text" title={ev.asset_id}>{ev.asset_name || ev.asset_id.split("/").pop() || ev.asset_id}</span>
          <span className="shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-text-3">{ev.asset_type}</span>
          {ev.kind === "new_exposure" && ev.public_ip ? (
            <span className="shrink-0 rounded bg-red/10 px-1.5 py-0.5 text-[11px] font-medium text-red">Now internet-reachable: <span className="font-mono">{ev.public_ip}</span></span>
          ) : ev.public_ip ? (
            <span className="shrink-0 text-[11px] text-text-3">public IP <span className="font-mono text-teal">{ev.public_ip}</span></span>
          ) : null}
          {hiddenBy && <span className="shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-text-3">hidden</span>}
        </div>
        {ev.field && (ev.old_value || ev.new_value) && (
          <div className="truncate text-[11px] text-text-3">
            {fieldLabel(ev.field)}: {ev.old_value && <span className="line-through">{ev.old_value}</span>}{ev.old_value && " → "}<span className="text-text-2">{ev.new_value ?? "—"}</span>
          </div>
        )}
        {ev.why && <div className="truncate text-[11px] text-text-3" title={ev.why}>{ev.why}</div>}
      </td>
      <td className="whitespace-nowrap py-1.5 pr-2 align-top"><Where provider={ev.provider} account={ev.account_id} region={ev.region} /></td>
      <td className="py-1.5 pr-2 text-right align-top text-[11px] tabular-nums text-text-3">1</td>
      <td className="whitespace-nowrap py-1.5 pr-2 align-top">
        <FindingsCell
          count={ev.findings_count} unknown={ev.findings_known ? 0 : 1} total={1} reason={ev.findings_unknown_reason}
          onOpen={(e) => { e.stopPropagation(); e.preventDefault(); void navigate({ to: "/investigate/findings", search: findingsListSearch({ q: ev.asset_id, grouped: false }) }); }}
        />
      </td>
      <td className="whitespace-nowrap py-1.5 pr-2 align-top"><RiskCell score={ev.max_score} unknown={ev.score_known ? 0 : 1} total={1} /></td>
      <td className="whitespace-nowrap py-1.5 pr-3 text-right align-top text-[11px] text-text-3" title={new Date(ev.detected_at).toLocaleString()}>{timeAgo(ev.detected_at, "compact")}</td>
      <td className="py-1.5 pr-3 text-right align-top">
        {onHide && (
          <button
            className="rounded px-1.5 py-0.5 text-[11px] text-text-3 hover:bg-surface-3 hover:text-text"
            onClick={(e) => { e.stopPropagation(); onHide(); }}
            title="Hide changes like this from the Drift view"
          >
            Hide…
          </button>
        )}
      </td>
    </tr>
  );
}

const MEMBERS_PAGE = 50;

// GroupMembers lists a group's members, a page at a time.
function GroupMembers({ base, group, onOpenAsset }: { base: DriftViewParams; group: DriftGroup; onOpenAsset: (id: string) => void }) {
  const [limit, setLimit] = useState(MEMBERS_PAGE);
  const q = useDriftView({ ...base, view: "flat", group: group.key, offset: 0, limit });
  if (q.isError) {
    return <tr><td colSpan={8} className="px-8 py-2"><ErrorNote message="Could not load this group's changes." /></td></tr>;
  }
  if (!q.data) {
    return <tr><td colSpan={8} className="px-8 py-2 text-[11px] text-text-3">Loading {group.count.toLocaleString()} changes…</td></tr>;
  }
  return (
    <>
      {q.data.events.map((ev) => <EventRow key={`${ev.kind}:${ev.asset_id}`} ev={ev} onOpenAsset={onOpenAsset} nested />)}
      {q.data.events_total > q.data.events.length && (
        <tr className="border-t border-border/60">
          <td colSpan={8} className="py-1.5 pl-8 text-[11px] text-text-3">
            Showing {q.data.events.length.toLocaleString()} of {q.data.events_total.toLocaleString()}.{" "}
            <button className="text-teal hover:underline" onClick={() => setLimit((l) => Math.min(l + MEMBERS_PAGE * 4, 500))}>Show more</button>
          </td>
        </tr>
      )}
    </>
  );
}

// GroupRow is one collapsed group: "47 ebs_volume first seen · us-east-2".
export function GroupRow({
  group, base, onOpenAsset, onHide, canHide,
}: {
  group: DriftGroup;
  base: DriftViewParams;
  onOpenAsset: (id: string) => void;
  onHide: (g: DriftGroup) => void;
  canHide: boolean;
}) {
  const [open, setOpen] = useState(false);
  if (group.count === 1) {
    return <EventRow ev={group.hidden > 0 ? { ...group.sample, hidden_by: "mute" } : group.sample} onOpenAsset={onOpenAsset} onHide={canHide ? () => onHide(group) : undefined} />;
  }
  const kindLabel = (KIND_CONFIG[group.kind] ?? KIND_CONFIG.new_asset).label.toLowerCase();
  return (
    <>
      <tr className="cursor-pointer border-t border-border/60 hover:bg-surface-2" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        <td className="py-1.5 pl-3 pr-2 align-top"><KindBadge kind={group.kind} /></td>
        <td className="max-w-0 py-1.5 pr-2 align-top">
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-text-3">{open ? "▾" : "▸"}</span>
            <span className="text-[13px] font-semibold tabular-nums text-text">{group.count.toLocaleString()}</span>
            <span className="text-[13px] text-text-2">{group.asset_type} {kindLabel}</span>
            <span className="truncate font-mono text-[12px] text-text-3" title={group.pattern}>{group.pattern}</span>
            {group.hidden > 0 && <span className="shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-text-3">{group.hidden} hidden</span>}
          </div>
          <div className="truncate text-[11px] text-text-3">e.g. {group.sample.asset_name || group.sample.asset_id}</div>
        </td>
        <td className="whitespace-nowrap py-1.5 pr-2 align-top"><Where provider={group.provider} account={group.account_id} region={group.region} /></td>
        <td className="py-1.5 pr-2 text-right align-top text-[12px] font-medium tabular-nums text-text-2">{group.count.toLocaleString()}</td>
        <td className="whitespace-nowrap py-1.5 pr-2 align-top"><FindingsCell count={group.findings_count} unknown={group.findings_unknown} total={group.count} /></td>
        <td className="whitespace-nowrap py-1.5 pr-2 align-top"><RiskCell score={group.max_score} unknown={group.score_unknown} total={group.count} /></td>
        <td className="whitespace-nowrap py-1.5 pr-3 text-right align-top text-[11px] text-text-3" title={`${new Date(group.first_detected).toLocaleString()} – ${new Date(group.last_detected).toLocaleString()}`}>{timeAgo(group.last_detected, "compact")}</td>
        <td className="py-1.5 pr-3 text-right align-top">
          {canHide && (
            <button
              className="rounded px-1.5 py-0.5 text-[11px] text-text-3 hover:bg-surface-3 hover:text-text"
              onClick={(e) => { e.stopPropagation(); onHide(group); }}
              title="Hide changes like these from the Drift view"
            >
              Hide…
            </button>
          )}
        </td>
      </tr>
      {open && <GroupMembers base={base} group={group} onOpenAsset={onOpenAsset} />}
    </>
  );
}

export function DriftTableHead() {
  return (
    <thead>
      <tr className="text-left text-[11px] uppercase tracking-wider text-text-3">
        <th className="w-36 py-1.5 pl-3 pr-2 font-medium">Change</th>
        <th className="py-1.5 pr-2 font-medium">Asset</th>
        <th className="w-56 py-1.5 pr-2 font-medium">Where</th>
        <th className="w-14 py-1.5 pr-2 text-right font-medium">Count</th>
        <th className="w-32 py-1.5 pr-2 font-medium">Findings</th>
        <th className="w-20 py-1.5 pr-2 font-medium">Risk</th>
        <th className="w-16 py-1.5 pr-3 text-right font-medium">Last</th>
        <th className="w-16 py-1.5 pr-3" />
      </tr>
    </thead>
  );
}
