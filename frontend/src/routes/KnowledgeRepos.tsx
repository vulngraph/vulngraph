import { useState } from "react";
import { useContextRepos, useSetContextRepo } from "../lib/queries";
import { Card, ErrorNote, Loading } from "../components/ui";

const REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9_.-]+$/;

// A repo's own .vulngraph/context.yaml feeds claims. Ignoring a repo retires the claims
// its file declared at once and stops the sync reading the file until you turn it back
// on; the setting is yours, kept across syncs and restarts.
export function ContextRepos() {
  const q = useContextRepos();
  const set = useSetContextRepo();
  const [repo, setRepo] = useState("");
  const invalid = repo.trim() !== "" && !REPO.test(repo.trim());

  return (
    <Card className="max-w-3xl">
      <h2 className="mb-1 font-display text-sm text-text">Repo context files</h2>
      <p className="mb-3 text-xs text-text-3">
        Repos that declare facts about themselves in .vulngraph/context.yaml. Ignore a repo to retire what its file
        declared and stop reading it.
      </p>
      {q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load repos: ${(q.error as Error).message}`} />}
      {q.data && q.data.length === 0 && <p className="text-xs text-text-3">No repo has declared anything yet.</p>}
      {q.data?.map((r) => (
        <div key={r.repo} className="flex items-center justify-between gap-3 border-t border-border-subtle/40 py-2 text-xs first:border-0">
          <span className="break-all font-mono text-text-2">{r.repo}</span>
          <label className="flex flex-shrink-0 items-center gap-1.5 text-text-3">
            <input
              type="checkbox"
              checked={r.ignored}
              disabled={set.isPending}
              onChange={(e) => set.mutate({ repo: r.repo, ignored: e.target.checked })}
              aria-label={`Ignore the context file of ${r.repo}`}
            />
            ignore
          </label>
        </div>
      ))}
      <form
        className="mt-3 flex flex-wrap items-center gap-2 text-xs"
        onSubmit={(e) => {
          e.preventDefault();
          if (repo.trim() && !invalid) set.mutate({ repo: repo.trim(), ignored: true }, { onSuccess: () => setRepo("") });
        }}
      >
        <input
          value={repo}
          onChange={(e) => setRepo(e.target.value)}
          placeholder="owner/name"
          aria-label="Repo to ignore"
          className="rounded border border-border-subtle bg-transparent px-2 py-1 font-mono text-text"
        />
        <button
          type="submit"
          disabled={set.isPending || repo.trim() === "" || invalid}
          className="rounded border border-border-subtle px-2 py-1 text-text-2 hover:border-teal/50 hover:text-teal disabled:opacity-50"
        >
          Ignore repo
        </button>
        {invalid && <span className="text-amber">a repo is owner/name</span>}
      </form>
      {set.isError && <ErrorNote message={(set.error as Error).message} />}
    </Card>
  );
}
