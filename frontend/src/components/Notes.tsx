import { useState } from "react";
import type { Note, NoteSubjectKind } from "../lib/api";
import { useAddNote, useConfirmNote, useDeleteNote, useIsAdmin, useNotes } from "../lib/queries";
import { expiryBounds, expiryToISO } from "../lib/expiry";
import { ExpiryLabel, ExpiryPicker } from "./SuppressionExpiry";

export const MAX_NOTE_LENGTH = 2000;

// Notes shows the short expiring context attached to an asset or a finding.
// Anyone signed in can read; writing, confirming and deleting are admin-only,
// matching the write gate on the note endpoints. Notes are context only — they
// never change a score or silence a finding.
export function Notes({ subjectKind, subjectId }: { subjectKind: NoteSubjectKind; subjectId: string }) {
  const isAdmin = useIsAdmin();
  const q = useNotes(subjectKind, subjectId);

  return (
    <div className="flex flex-col gap-2">
      <p className="text-[11px] text-text-3">
        Notes are context for people and assistants. They do not change scores or silence findings.
      </p>
      {q.isLoading && <span className="text-[11px] text-text-3">Loading notes…</span>}
      {q.isError && (
        <span role="alert" className="text-[11px] text-red">
          Could not load notes: {(q.error as Error).message}
        </span>
      )}
      {q.data && q.data.length === 0 && <span className="text-[11px] text-text-3">No notes yet.</span>}
      {q.data && q.data.length > 0 && (
        <ul className="flex flex-col gap-2">
          {q.data.map((n) => (
            <NoteRow key={n.id} note={n} isAdmin={isAdmin} />
          ))}
        </ul>
      )}
      {isAdmin && <AddNote subjectKind={subjectKind} subjectId={subjectId} />}
    </div>
  );
}

function NoteRow({ note: n, isAdmin }: { note: Note; isAdmin: boolean }) {
  const confirm = useConfirmNote();
  const del = useDeleteNote();
  const [arming, setArming] = useState(false);
  const failed = confirm.isError ? confirm.error : del.isError ? del.error : null;

  return (
    <li className="rounded-lg border border-border-subtle bg-surface p-2.5">
      {n.status === "proposed" && (
        <div
          title="An agent wrote this note and no person has confirmed it yet"
          className="mb-1 inline-block rounded border border-amber/30 bg-amber/10 px-1 py-0.5 text-[11px] font-medium uppercase text-amber"
        >
          Proposed by an agent — not confirmed
        </div>
      )}
      <p className="whitespace-pre-wrap break-words text-[12px] text-text-2">{n.body}</p>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-text-3">
        <span>{n.author}</span>
        <span>· {new Date(n.created_at).toLocaleDateString()}</span>
        <span>· <ExpiryLabel expiresAt={n.expires_at} /> ({new Date(n.expires_at).toLocaleDateString()})</span>
        {n.status === "confirmed" && n.confirmed_by && <span>· confirmed by {n.confirmed_by}</span>}
        {isAdmin && (
          <span className="ml-auto flex items-center gap-1.5">
            {n.status === "proposed" && (
              <button
                onClick={() => confirm.mutate(n.id)}
                disabled={confirm.isPending}
                title="Vouch for this note — it keeps its expiry"
                className="rounded-lg border border-teal/30 bg-teal/10 px-2.5 py-1 text-[11px] font-medium text-teal transition-colors hover:bg-teal/20 disabled:opacity-40"
              >
                Confirm
              </button>
            )}
            <button
              onClick={() => (arming ? del.mutate(n.id) : setArming(true))}
              disabled={del.isPending}
              className="rounded-lg border border-red/30 bg-red/10 px-2.5 py-1 text-[11px] font-medium text-red transition-colors hover:bg-red/20 disabled:opacity-40"
            >
              {arming ? "Confirm delete?" : "Delete"}
            </button>
            {arming && (
              <button onClick={() => setArming(false)} className="px-1 text-[11px] text-text-3 hover:text-text-2">
                cancel
              </button>
            )}
          </span>
        )}
      </div>
      {failed && (
        <span role="alert" className="mt-1 block text-[11px] text-red">
          {(failed as Error).message}
        </span>
      )}
    </li>
  );
}

function AddNote({ subjectKind, subjectId }: { subjectKind: NoteSubjectKind; subjectId: string }) {
  const add = useAddNote();
  const [body, setBody] = useState("");
  const [expiry, setExpiry] = useState(() => expiryBounds().initial);
  const trimmed = body.trim();
  const tooLong = body.length > MAX_NOTE_LENGTH;
  const invalid = !trimmed || tooLong || !expiry;

  const submit = () => {
    if (invalid || add.isPending) return;
    add.mutate(
      { subjectKind, subjectId, body: trimmed, expiresAt: expiryToISO(expiry) },
      { onSuccess: () => setBody("") },
    );
  };

  return (
    <div className="flex flex-col gap-1.5">
      <textarea
        aria-label="note"
        value={body}
        onChange={(e) => setBody(e.target.value)}
        rows={3}
        placeholder="Add a note…"
        className="w-full rounded-lg border border-border-subtle bg-surface px-2 py-1.5 text-[11px] text-text placeholder:text-text-3 focus:border-amber/40 focus:outline-none"
      />
      <div className="flex flex-wrap items-center gap-2">
        <span className={`text-[11px] ${tooLong ? "text-red" : "text-text-3"}`}>
          {body.length}/{MAX_NOTE_LENGTH}
        </span>
        <ExpiryPicker value={expiry} onChange={setExpiry} label="expires" ariaLabel="note expiry" />
        <button
          onClick={submit}
          disabled={invalid || add.isPending}
          className="ml-auto rounded-lg border border-amber/30 bg-amber/10 px-2.5 py-1.5 text-[11px] font-medium text-amber transition-colors hover:bg-amber/20 disabled:opacity-40"
        >
          Add note
        </button>
      </div>
      {tooLong && (
        <span role="alert" className="text-[11px] text-red">
          A note can be at most {MAX_NOTE_LENGTH} characters.
        </span>
      )}
      {add.isError && (
        <span role="alert" className="text-[11px] text-red">
          {(add.error as Error).message}
        </span>
      )}
    </div>
  );
}
