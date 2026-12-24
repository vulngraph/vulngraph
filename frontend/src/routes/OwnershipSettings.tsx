import { useEffect, useState } from "react";
import type { OwnerAliasGroup, OwnerSettings } from "../lib/api";
import { useIsAdmin, useOwnerKeySuggestions, useOwnerSettings, useSaveOwnerSettings } from "../lib/queries";
import { ErrorNote, Loading } from "../components/ui";

// A draft alias group: its aliases as the comma-separated text the person types.
type DraftGroup = { canonical: string; aliases: string };

function toDraft(groups: OwnerAliasGroup[]): DraftGroup[] {
  return groups.map((g) => ({ canonical: g.canonical, aliases: g.aliases.join(", ") }));
}

function fromDraft(groups: DraftGroup[]): OwnerAliasGroup[] {
  return groups
    .map((g) => ({
      canonical: g.canonical.trim(),
      aliases: g.aliases.split(",").map((a) => a.trim()).filter(Boolean),
    }))
    .filter((g) => g.canonical || g.aliases.length);
}

const inputClass =
  "rounded border border-border-subtle bg-surface px-2 py-1 text-xs text-text placeholder:text-text-3 focus:outline-none focus:ring-1 focus:ring-accent disabled:opacity-60";
const buttonClass =
  "rounded border border-border-subtle px-2 py-1 text-[11px] text-text-2 hover:bg-surface-2 disabled:opacity-40";

// Rendered as the Ownership section inside Settings: the owner tag keys
// resolution consults, owner-like keys it does not, and the alias groups that
// name one team by several labels.
export function OwnershipSection() {
  const { data, isLoading, isError, error } = useOwnerSettings();
  if (isLoading) return <Loading />;
  if (isError || !data) return <ErrorNote message={(error as Error | null)?.message ?? "The owner configuration could not be read"} />;
  return <OwnershipEditor saved={data} />;
}

function OwnershipEditor({ saved }: { saved: OwnerSettings }) {
  const isAdmin = useIsAdmin();
  const save = useSaveOwnerSettings();
  const [keys, setKeys] = useState<string[]>(saved.tag_keys);
  const [groups, setGroups] = useState<DraftGroup[]>(toDraft(saved.aliases));
  const [newKey, setNewKey] = useState("");
  useEffect(() => {
    setKeys(saved.tag_keys);
    setGroups(toDraft(saved.aliases));
  }, [saved]);

  const submit = (tagKeys: string[], aliasGroups: DraftGroup[]) =>
    save.mutate({ tag_keys: tagKeys, aliases: fromDraft(aliasGroups) });
  const dirty =
    JSON.stringify(keys) !== JSON.stringify(saved.tag_keys) ||
    JSON.stringify(fromDraft(groups)) !== JSON.stringify(saved.aliases);

  function addKey(k: string) {
    const key = k.trim();
    if (!key || keys.includes(key) || saved.env_tag_keys.includes(key)) return;
    setKeys([...keys, key]);
    setNewKey("");
  }

  return (
    <div className="space-y-6">
      <section>
        <h2 className="text-sm font-medium text-text">Owner tag keys</h2>
        <p className="mt-1 text-xs text-text-3">
          The first key present on a resource names its owner. Without one, the owner comes from the CODEOWNERS of the
          repository that declares it. These keys are consulted in order: first the built-in keys and OWNER_TAG_KEYS,
          then the keys added here.
        </p>
        <div className="mt-2 flex flex-wrap gap-1.5" aria-label="Built-in owner tag keys">
          {saved.env_tag_keys.map((k) => (
            <span key={k} className="rounded bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-text-3" title="Set by OWNER_TAG_KEYS or built in">
              {k}
            </span>
          ))}
          {keys.map((k) => (
            <span key={k} className="flex items-center gap-1 rounded bg-accent/10 px-2 py-0.5 font-mono text-[11px] text-text-2">
              {k}
              {isAdmin && (
                <button aria-label={`Remove ${k}`} className="text-text-3 hover:text-red" onClick={() => setKeys(keys.filter((x) => x !== k))}>
                  ×
                </button>
              )}
            </span>
          ))}
        </div>
        {isAdmin && (
          <div className="mt-2 flex gap-1.5">
            <input
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && addKey(newKey)}
              placeholder="tag key, e.g. owned_by"
              aria-label="New owner tag key"
              className={inputClass}
            />
            <button className={buttonClass} onClick={() => addKey(newKey)} disabled={!newKey.trim()}>
              Add key
            </button>
          </div>
        )}
        <KeySuggestions
          canAdd={isAdmin}
          onAdd={(k) => {
            const next = [...keys, k];
            setKeys(next);
            submit(next, groups);
          }}
          pending={save.isPending}
        />
      </section>

      <section>
        <h2 className="text-sm font-medium text-text">Owner aliases</h2>
        <p className="mt-1 text-xs text-text-3">
          Labels that name the same team. Owners are stored, shown and filtered under the canonical name. Labels are
          compared without case, a leading @org/, or an email domain, so jane.doe@example.com matches jane.doe.
        </p>
        <div className="mt-2 space-y-1.5">
          {groups.map((g, i) => (
            <div key={i} className="flex items-center gap-1.5">
              <input
                value={g.canonical}
                disabled={!isAdmin}
                onChange={(e) => setGroups(groups.map((x, j) => (j === i ? { ...x, canonical: e.target.value } : x)))}
                placeholder="canonical, e.g. product-security"
                aria-label={`Canonical name ${i + 1}`}
                className={`${inputClass} w-48`}
              />
              <span className="text-xs text-text-3">=</span>
              <input
                value={g.aliases}
                disabled={!isAdmin}
                onChange={(e) => setGroups(groups.map((x, j) => (j === i ? { ...x, aliases: e.target.value } : x)))}
                placeholder="aliases, comma-separated: prodsec, security"
                aria-label={`Aliases ${i + 1}`}
                className={`${inputClass} flex-1`}
              />
              {isAdmin && (
                <button aria-label={`Remove alias group ${i + 1}`} className={buttonClass} onClick={() => setGroups(groups.filter((_, j) => j !== i))}>
                  Remove
                </button>
              )}
            </div>
          ))}
          {groups.length === 0 && <p className="text-xs text-text-3">No aliases yet.</p>}
        </div>
        {isAdmin && (
          <button className={`${buttonClass} mt-2`} onClick={() => setGroups([...groups, { canonical: "", aliases: "" }])}>
            Add alias group
          </button>
        )}
      </section>

      {isAdmin ? (
        <div className="flex items-center gap-3">
          <button
            onClick={() => submit(keys, groups)}
            disabled={!dirty || save.isPending}
            className="rounded border border-accent/30 bg-accent/10 px-3 py-1.5 text-xs font-medium text-accent hover:bg-accent/20 disabled:opacity-40"
          >
            {save.isPending ? "Saving…" : "Save"}
          </button>
          {save.isError && <span role="alert" className="text-xs text-red">{(save.error as Error).message}</span>}
          {saved.updated_at && (
            <span className="text-[11px] text-text-3">
              Last saved by {saved.updated_by || "unknown"} at {new Date(saved.updated_at).toLocaleString()}
            </span>
          )}
        </div>
      ) : (
        <p className="text-xs text-text-3">Admin access required to change ownership settings.</p>
      )}
      <p className="text-[11px] text-text-3">
        Owner filters and counts use a change at once. Findings are re-routed to the canonical owner when they are next
        enriched.
      </p>
    </div>
  );
}

function KeySuggestions({ canAdd, onAdd, pending }: { canAdd: boolean; onAdd: (key: string) => void; pending: boolean }) {
  const { data, isLoading, isError } = useOwnerKeySuggestions();
  if (isLoading) return null;
  if (isError || !data) return <p className="mt-2 text-[11px] text-text-3">Suggested keys could not be read.</p>;
  if (data.items.length === 0) return <p className="mt-2 text-[11px] text-text-3">No other owner-like tag keys found on live assets.</p>;
  return (
    <div className="mt-3">
      <h3 className="text-xs font-medium text-text-2">Owner-like keys not consulted</h3>
      <ul className="mt-1 space-y-1" aria-label="Suggested owner tag keys">
        {data.items.map((s) => (
          <li key={s.key} className="flex items-center gap-2 text-xs">
            <span className="font-mono text-text-2">{s.key}</span>
            <span className="text-text-3">on {s.assets} assets</span>
            {canAdd && (
              <button className={buttonClass} disabled={pending} onClick={() => onAdd(s.key)} aria-label={`Add ${s.key} to owner tag keys`}>
                Add
              </button>
            )}
          </li>
        ))}
      </ul>
      {data.truncated && <p className="mt-1 text-[11px] text-text-3">More owner-like keys exist than are listed.</p>}
    </div>
  );
}
