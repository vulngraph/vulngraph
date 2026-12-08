import { useState } from "react";
import { APIError, type RuntimeEventSummary } from "../lib/api";
import { expiryAfterDays, expiryBounds, expiryFromISO, expiryToISO } from "../lib/expiry";
import { useClearRuntimeExpected, useConfirmRuntimeExpected, useSetRuntimeExpected } from "../lib/queries";
import { expectedDate, expectedKind } from "../lib/runtimeEvents";
import { ExpiryPicker } from "./SuppressionExpiry";

export const MAX_EXPECTED_REASON = 500;
const DEFAULT_EXPECTED_DAYS = 30;

const BUTTON =
  "rounded border border-border-subtle px-1.5 py-0.5 text-[11px] text-text-2 transition-colors hover:bg-surface-2 disabled:opacity-40";

// ErrorText shows a failed mark action. changed names what a 409 means for a
// confirm or clear: it changed after it was read, the page has refetched, and
// the person is told to review what is shown now.
function ErrorText({ error, changed }: { error: unknown; changed?: string }) {
  if (!error) return null;
  if (changed && error instanceof APIError && error.status === 409) {
    return (
      <span role="status" className="text-[11px] text-amber">
        This {changed} changed, review it again.
      </span>
    );
  }
  return (
    <span role="alert" className="text-[11px] text-red">
      {(error as Error).message}
    </span>
  );
}

// ExpectedChip is the calm marker in the card header of a rule a person marked
// expected. Severity stays visible beside it.
export function ExpectedChip() {
  return (
    <span className="rounded border border-teal/30 bg-teal/10 px-1.5 py-0.5 text-[11px] font-medium text-teal">
      Expected
    </span>
  );
}

// whoDecided names who is behind a confirmed mark: the person who set it, or
// the agent that suggested it and the person who confirmed.
function whoDecided(x: NonNullable<RuntimeEventSummary["expected"]>): string {
  if (x.author_kind !== "agent") return `· set by ${x.set_by}`;
  return x.confirmed_by
    ? `· suggested by ${x.set_by}, confirmed by ${x.confirmed_by}`
    : `· suggested by ${x.set_by}`;
}

// ExpectedLine says what is recorded about a rule: a person's mark, an agent's
// unconfirmed suggestion, or a lapsed mark. Admins can confirm or dismiss a
// suggestion. Marks are context only; the rule's events stay listed.
export function ExpectedLine({
  viewedAssetId,
  event: e,
  isAdmin,
  nowMs,
}: {
  viewedAssetId: string;
  event: RuntimeEventSummary;
  isAdmin: boolean;
  nowMs: number;
}) {
  const confirm = useConfirmRuntimeExpected();
  const clear = useClearRuntimeExpected();
  const [editing, setEditing] = useState(false);
  const kind = expectedKind(e, nowMs);
  const x = e.expected;
  if (!x || !kind) return null;
  const key = { assetId: x.asset_id, source: e.source, rule: e.rule, revision: x.revision };
  const busy = confirm.isPending || clear.isPending;
  return (
    <div className="mt-1.5 flex flex-col gap-1">
      <p className="break-words text-[12px] text-text-2">
        {kind === "expected" && (
          <>
            Expected until {expectedDate(x.expires_at)} — {x.reason} {whoDecided(x)}
          </>
        )}
        {kind === "suggested" && (
          <>
            Suggested as expected by an agent ({x.set_by}) until {expectedDate(x.expires_at)}: {x.reason}
          </>
        )}
        {kind === "lapsed" && (
          <span className="text-text-3">
            Was marked expected until {expectedDate(x.expires_at)}: {x.reason}
          </span>
        )}
        {kind === "lapsed-suggestion" && (
          <span className="text-text-3">An unconfirmed suggestion expired on {expectedDate(x.expires_at)}</span>
        )}
      </p>
      {kind === "suggested" && isAdmin && (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" disabled={busy} onClick={() => confirm.mutate(key)} className={BUTTON}>
            Confirm
          </button>
          {!editing && (
            <button type="button" disabled={busy} onClick={() => setEditing(true)} className={BUTTON}>
              Edit and mark expected
            </button>
          )}
          <button type="button" disabled={busy} onClick={() => clear.mutate(key)} className={BUTTON}>
            Dismiss
          </button>
        </div>
      )}
      {kind === "suggested" && isAdmin && editing && (
        <MarkExpectedForm
          viewedAssetId={viewedAssetId}
          markAssetId={x.asset_id}
          event={e}
          initial={{ reason: x.reason, expiresAt: x.expires_at }}
          onDone={() => setEditing(false)}
        />
      )}
      <ErrorText error={confirm.error ?? clear.error} changed="suggestion" />
    </div>
  );
}

// ClearExpectedButton removes a confirmed mark from the action row.
export function ClearExpectedButton({ event: e }: { event: RuntimeEventSummary }) {
  const clear = useClearRuntimeExpected();
  const x = e.expected;
  if (!x) return null;
  return (
    <>
      <button
        type="button"
        disabled={clear.isPending}
        onClick={() => clear.mutate({ assetId: x.asset_id, source: e.source, rule: e.rule, revision: x.revision })}
        className="text-[11px] text-text-2 hover:underline disabled:opacity-40"
      >
        Clear
      </button>
      <ErrorText error={clear.error} changed="mark" />
    </>
  );
}

// MarkExpectedForm records a person's judgement (pre-filled from an agent's suggestion when initial is given) that this rule is expected on
// this workload: a reason and an expiry (30 days by default). It never hides
// events or changes a score. markAssetId is where the mark is stored: on a pod's
// page, the workload that owns the pod.
export function MarkExpectedForm({
  viewedAssetId,
  markAssetId,
  event: e,
  initial,
  onDone,
}: {
  viewedAssetId: string;
  markAssetId: string;
  event: RuntimeEventSummary;
  initial?: { reason: string; expiresAt: string };
  onDone: () => void;
}) {
  const set = useSetRuntimeExpected();
  const [reason, setReason] = useState(initial?.reason ?? "");
  const [expiry, setExpiry] = useState(() =>
    initial ? expiryFromISO(initial.expiresAt) : expiryAfterDays(DEFAULT_EXPECTED_DAYS),
  );
  const trimmed = reason.trim();
  const tooLong = [...reason].length > MAX_EXPECTED_REASON;
  const { min, max } = expiryBounds();
  const badExpiry = !expiry || expiry < min || expiry > max;
  const invalid = !trimmed || tooLong || badExpiry;

  const submit = () => {
    if (invalid || set.isPending) return;
    set.mutate(
      { assetId: markAssetId, source: e.source, rule: e.rule, reason: trimmed, expiresAt: expiryToISO(expiry) },
      { onSuccess: onDone },
    );
  };

  return (
    <div className="mt-2 flex flex-col gap-1.5 rounded border border-border-subtle bg-surface-2 p-2">
      <textarea
        aria-label="why this is expected"
        value={reason}
        onChange={(ev) => setReason(ev.target.value)}
        rows={2}
        placeholder="Why is this expected here? For example: the release job opens a shell on release days."
        className="w-full rounded border border-border-subtle bg-surface px-2 py-1.5 text-[11px] text-text placeholder:text-text-3 focus:border-amber/40 focus:outline-none"
      />
      <div className="flex flex-wrap items-center gap-2">
        <span className={`text-[11px] ${tooLong ? "text-red" : "text-text-3"}`}>
          {[...reason].length}/{MAX_EXPECTED_REASON}
        </span>
        <ExpiryPicker value={expiry} onChange={setExpiry} label="expires" ariaLabel="expected expiry" />
        <span className="ml-auto flex items-center gap-2">
          <button type="button" onClick={onDone} className="text-[11px] text-text-3 hover:underline">
            Cancel
          </button>
          <button
            type="button"
            onClick={submit}
            disabled={invalid || set.isPending}
            className="rounded-lg border border-amber/30 bg-amber/10 px-2.5 py-1 text-[11px] font-medium text-amber transition-colors hover:bg-amber/20 disabled:opacity-40"
          >
            Save
          </button>
        </span>
      </div>
      {markAssetId !== viewedAssetId && (
        <p className="text-[11px] text-text-3">
          This applies to the workload {markAssetId}, so it covers all its pods, not only this one.
        </p>
      )}
      <p className="text-[11px] text-text-3">
        This records your judgement and lapses on the date above. The events stay listed and no score changes.
      </p>
      {tooLong && (
        <span role="alert" className="text-[11px] text-red">
          A reason can be at most {MAX_EXPECTED_REASON} characters.
        </span>
      )}
      <ErrorText error={set.error} />
    </div>
  );
}
