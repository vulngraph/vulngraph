import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { useControlResources, useIsAdmin, useMarkIntended } from "../lib/queries";
import type { ComplianceResourceFinding } from "../lib/api";
import { ErrorNote, KevBadge, Loading, ScoreBadge, SeverityBadge } from "../components/ui";
import { ExpiryLabel, ExpiryPicker } from "../components/SuppressionExpiry";
import { expiryBounds, expiryToISO } from "../lib/expiry";

// ownerLabel says who to send a fix to, and how sure the resolution is. An
// unresolved owner is not "unowned".
function ownerLabel(r: ComplianceResourceFinding): string {
  if (r.owner_source === "") return "owner not resolved yet";
  if (r.owner_source === "none" || !r.owner_team) return "no owner found";
  return `${r.owner_team} (${r.owner_source}${r.owner_confidence ? `, ${r.owner_confidence} confidence` : ""})`;
}

// fixWhere says where the fix goes: a repository when a code location is
// known, else the console account and region, else unknown.
function fixWhere(r: ComplianceResourceFinding): string {
  if (r.fix_in_code) return `in code: ${r.fix_target.replace(/^repo:/, "")}`;
  const m = /^console:([^:]*):(.*)$/.exec(r.fix_target);
  if (m) return `no code location known — apply in the console (account ${m[1] || "unknown"}, ${m[2] || "global"})`;
  return "fix location unknown";
}

// CheckResources is one failing check's resources, most urgent first, a page
// at a time: what each is, why it fails, where to fix it, who owns it.
export function CheckResources({ controlId, checkId }: { controlId: string; checkId: string }) {
  const q = useControlResources(controlId, checkId);
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorNote message={(q.error as Error).message} />;
  // One row per resource across pages too: a later page can repeat a resource
  // a higher-scored finding already listed.
  const seen = new Set<string>();
  const items = (q.data?.pages ?? []).flatMap((p) => p.items).filter((r) => {
    if (!r.resource_id) return true;
    if (seen.has(r.resource_id)) return false;
    seen.add(r.resource_id);
    return true;
  });
  return (
    <div className="mt-2" data-testid="check-resources">
      {items.length === 0 && <p className="text-[11px] text-text-3">No failing resource on this page.</p>}
      <ul className="space-y-2">
        {items.map((r) => (
          <ResourceRow key={r.finding_id} controlId={controlId} checkId={checkId} r={r} />
        ))}
      </ul>
      {q.hasNextPage && (
        <button type="button" className="mt-2 text-[11px] text-teal hover:underline disabled:opacity-50"
          disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          {q.isFetchingNextPage ? "Loading…" : "Load more resources"}
        </button>
      )}
    </div>
  );
}

// ResourceRow is one failing resource. An admin can mark it intended for this
// control: a form asks for the reason and the expiry, never a browser dialog.
function ResourceRow({ controlId, checkId, r }: { controlId: string; checkId: string; r: ComplianceResourceFinding }) {
  const isAdmin = useIsAdmin();
  const mark = useMarkIntended();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState(() => expiryBounds().initial);
  const name = r.resource_name || r.resource_id || "a resource the finding does not name";
  return (
    <li className="rounded border border-border-subtle/60 bg-bg/40 px-2.5 py-2 text-[11px]" data-testid="failing-resource">
      <div className="flex flex-wrap items-center gap-2">
        {r.score_known ? <ScoreBadge score={r.score} band={r.score_band} /> : <span>Score unknown</span>}
        <SeverityBadge severity={r.severity} />
        {r.known_exploited && <KevBadge />}
        {r.must_fix_class && (
          <span className="rounded border border-border-subtle px-1 py-px text-[10px] text-text-2" title={r.must_fix_reason}>
            {r.must_fix_class.replace("_", "-")}
          </span>
        )}
        {r.resource_id && r.asset_known ? (
          <Link to="/investigate/assets/$id" params={{ id: r.resource_id }} className="font-medium text-text hover:text-teal">
            {name}
          </Link>
        ) : (
          <span className="font-medium text-text">{name}</span>
        )}
        <span className="text-text-3">
          {[r.resource_type, r.asset_known ? `account ${r.account_id || "—"}` : "account unknown", r.region, r.environment && `env ${r.environment}`]
            .filter(Boolean).join(" · ")}
        </span>
        <Link to="/investigate/findings/$id" params={{ id: r.finding_id }} className="ml-auto text-teal hover:underline">
          View finding →
        </Link>
      </div>
      {r.resource_name && r.resource_id && r.resource_name !== r.resource_id && (
        <div className="mt-0.5 break-all font-mono text-[10px] text-text-3">{r.resource_id}</div>
      )}
      <div className="mt-1 space-y-0.5" data-testid="resource-evidence">
        <div className="text-text-3">Why it fails:</div>
        {r.evidence.length === 0 && <div className="text-text-2">{r.description || r.title}</div>}
        {r.evidence.map((e) => (
          <div key={e.key} className="break-all">
            <span className="font-mono text-text-3">{e.key}</span>: <span className="font-mono text-text-2">{e.value}</span>
          </div>
        ))}
      </div>
      <div className="mt-1 text-text-2" data-testid="resource-fix">
        <span className="text-text-3">Fix {fixWhere(r)}</span>
        {r.remediation && <>: {r.remediation}</>}
      </div>
      <div className="mt-0.5 text-text-2" data-testid="resource-owner">
        <span className="text-text-3">Owner: </span>{ownerLabel(r)}
      </div>
      {r.intended ? (
        <div className="mt-1 text-text-3" data-testid="resource-intended">
          Marked intended for this check: “{r.intended.reason}”{r.intended.created_by ? ` · ${r.intended.created_by}` : ""} · <ExpiryLabel expiresAt={r.intended.expires_at} />
        </div>
      ) : (
        isAdmin && r.resource_id && !open && (
          <button type="button" className="mt-1 text-teal hover:underline" onClick={() => setOpen(true)}>
            Mark intended
          </button>
        )
      )}
      {open && (
        <form
          aria-label={`Mark ${r.resource_id} intended`}
          className="mt-1 flex flex-wrap items-end gap-2 rounded border border-border-subtle bg-surface-2 p-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (!reason.trim()) return;
            mark.mutate(
              { controlId, checkId, resourceId: r.resource_id, reason: reason.trim(), expiresAt: expiryToISO(expiry) },
              { onSuccess: () => setOpen(false) },
            );
          }}
        >
          <p className="w-full text-text-3">
            Covers <span className="font-mono">{checkId}</span> on this resource only: another check failing it still fails the control.
          </p>
          <label className="flex min-w-[220px] flex-1 flex-col gap-1 text-text-3">
            Why is this intended?
            <textarea
              aria-label="reason"
              required
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              placeholder="e.g. public ingress load balancer for the API"
              className="rounded border border-border-subtle bg-surface px-1.5 py-1 text-[11px] text-text"
            />
          </label>
          <ExpiryPicker value={expiry} onChange={setExpiry} label="until" ariaLabel="exception expiry" />
          <button type="submit" disabled={!reason.trim() || mark.isPending}
            className="rounded border border-teal/30 bg-teal/10 px-2 py-1 text-teal hover:bg-teal/20 disabled:opacity-50">
            Save
          </button>
          <button type="button" className="px-2 py-1 text-text-3 hover:text-text" onClick={() => setOpen(false)}>
            Cancel
          </button>
          {mark.isError && <span className="w-full text-red" role="alert">{(mark.error as Error).message}</span>}
        </form>
      )}
    </li>
  );
}
