import { useState } from "react";
import type { NoteSuggestion } from "../lib/api";
import { useAddClaim, useClaimSuggestions } from "../lib/queries";
import { Card, ErrorNote, Loading } from "../components/ui";
import { expiryAfterDays, expiryBounds, expiryToISO } from "../lib/expiry";
import { RELATION_LABEL, valueParts, type ClaimRelation } from "../lib/claims";

const keyOf = (s: NoteSuggestion) => `${s.account}|${s.relation}|${JSON.stringify(s.value)}`;

// Account claims the account's own infrastructure code supports. Accepting posts an
// ordinary claim through POST /api/notes, so the signed-in admin is the one who
// declares it; the claim starts visible to unscoped callers only. Dismissing hides a
// suggestion until the page is reloaded.
export function ClaimSuggestions() {
  const [requested, setRequested] = useState(false);
  const [dismissed, setDismissed] = useState<Set<string>>(new Set());
  const q = useClaimSuggestions(requested);
  const rows = q.data?.pages.flatMap((p) => p.suggestions).filter((s) => !dismissed.has(keyOf(s)));
  const unread = q.data?.pages.flatMap((p) => p.unread_accounts) ?? [];

  return (
    <Card className="max-w-2xl">
      <h2 className="mb-1 font-display text-sm text-text">Suggested claims</h2>
      <p className="mb-3 text-xs text-text-3">
        Where one repo or team holds at least 80% of an account&apos;s resources that infrastructure code declares (at
        least 20 of them), it can be declared for the whole account. Tags are not used. You attest what you accept.
      </p>
      {!requested && (
        <button
          onClick={() => setRequested(true)}
          className="rounded border border-border-subtle px-2 py-1 text-xs text-text-2 hover:border-teal/50 hover:text-teal"
        >
          Find suggestions
        </button>
      )}
      {requested && q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load suggestions: ${(q.error as Error).message}`} />}
      {unread.length > 0 && (
        <ErrorNote message={`Attribution for ${unread.join(", ")} is missing, stale or incomplete; suggestions for these accounts are unknown.`} />
      )}
      {rows && rows.length === 0 && !q.error && unread.length === 0 && !q.hasNextPage && (
        <p className="text-xs text-text-3">Nothing to suggest.</p>
      )}
      {rows?.map((s) => (
        <SuggestionRow key={keyOf(s)} suggestion={s} onDismiss={() => setDismissed((d) => new Set(d).add(keyOf(s)))} />
      ))}
      {q.hasNextPage && (
        <button
          onClick={() => q.fetchNextPage()}
          disabled={q.isFetchingNextPage}
          className="mt-2 rounded border border-border-subtle px-2 py-1 text-[11px] text-text-2 hover:border-teal/50 hover:text-teal disabled:opacity-50"
        >
          {q.isFetchingNextPage ? "Loading…" : "Check more accounts"}
        </button>
      )}
    </Card>
  );
}

function SuggestionRow({ suggestion: s, onDismiss }: { suggestion: NoteSuggestion; onDismiss: () => void }) {
  const add = useAddClaim();
  const accept = () =>
    add.mutate({
      subject_kind: "account",
      subject_id: s.account,
      relation: s.relation,
      value: s.value,
      audience: [],
      verify_by: expiryToISO(expiryAfterDays(90)),
      expires_at: expiryToISO(expiryBounds().max),
    });
  return (
    <div className="border-t border-border-subtle/40 py-3 text-xs first:border-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text">{RELATION_LABEL[s.relation as ClaimRelation]}</span>
        <span className="text-text-3">account {s.account}</span>
        {valueParts({ relation: s.relation, value: s.value }).map((p) => (
          <span key={p.label} className="font-mono text-text-2">
            {p.text}
          </span>
        ))}
        <span className="text-text-3">· {s.coverage}</span>
      </div>
      {s.exceptions.length > 0 && (
        <details className="mt-1 text-text-3">
          <summary className="cursor-pointer">{s.exceptions.length} example exceptions</summary>
          <ul className="mt-1 space-y-0.5">
            {s.exceptions.map((e) => (
              <li key={e.asset_id} className="break-all">
                {e.asset_id} <span className="text-text-3">declared by </span>
                <span className="font-mono">{e.repo}</span>
                {e.team && <span> ({e.team})</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
      {add.isError && <ErrorNote message={(add.error as Error).message} />}
      <div className="mt-2 flex gap-2">
        <button
          onClick={accept}
          disabled={add.isPending}
          className="rounded border border-teal/50 px-2 py-1 text-teal hover:bg-teal/10 disabled:opacity-50"
        >
          Accept
        </button>
        <button
          onClick={onDismiss}
          disabled={add.isPending}
          className="rounded border border-border-subtle px-2 py-1 text-text-2 hover:text-text disabled:opacity-50"
        >
          Dismiss
        </button>
      </div>
    </div>
  );
}
