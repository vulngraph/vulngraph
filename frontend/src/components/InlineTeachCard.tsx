import { useState } from "react";
import { useAddClaim, useSubjectClaims } from "../lib/queries";
import { EMPTY_CLAIM_FORM, validateClaim } from "../lib/claims";
import type { AddNoteRequest, FindingContext } from "../lib/api";

type Tier = "prod" | "staging" | "dev";
type Relation = "environment" | "deploys_from";

export function InlineTeachCard({ finding: f, isAdmin }: { finding: FindingContext; isAdmin: boolean }) {
  const add = useAddClaim();
  const [repo, setRepo] = useState("");
  const [path, setPath] = useState("");
  const [label, setLabel] = useState("");
  const [tier, setTier] = useState<Tier>("prod");
  const [envAccount, setEnvAccount] = useState(false);
  const [repoAccount, setRepoAccount] = useState(false);
  const [saved, setSaved] = useState<Relation[]>([]);
  const account = f.provenance?.account_id;
  const provenanceType = (f.provenance as typeof f.provenance & { resource_type?: string })?.resource_type;
  const applicable = ![f.resource_type, provenanceType].some((type) => type === "package" || type === "github_repo");
  const assetClaims = useSubjectClaims("asset", f.resource_id ?? "", isAdmin && applicable);
  const accountClaims = useSubjectClaims("account", account ?? "", isAdmin && applicable);
  const claims = [...(assetClaims.data ?? []), ...(accountClaims.data ?? [])];
  const missingEnvironment = (!f.environment || f.environment === "unknown") && !claims.some((c) => c.relation === "environment");
  const missingRepo = f.code_links_known !== false && !f.code_links?.length && !f.impact?.fix_location?.repo && !claims.some((c) => c.relation === "deploys_from");
  const subjectAvailable = !!f.resource_id || !!account;
  const errors = validateClaim({ ...EMPTY_CLAIM_FORM, relation: "deploys_from", subjectId: f.resource_id ?? account ?? "", repo, path });
  const labelValid = label.trim().length > 0 && [...label.trim()].length <= 64 && !/[\p{Cc}\p{Cf}]/u.test(label);

  if (!isAdmin || !applicable || !subjectAvailable) return null;
  if (assetClaims.isLoading || accountClaims.isLoading) return null;
  if (assetClaims.isError || accountClaims.isError) return <p role="alert" className="text-xs text-red">Could not load existing claims.</p>;
  if (!missingEnvironment && !missingRepo && saved.length === 0) return null;

  function submit(relation: Relation, value: Record<string, string>, wholeAccount: boolean) {
    const useAccount = !!account && (wholeAccount || !f.resource_id);
    const now = Date.now();
    const request = {
      subject_kind: useAccount ? "account" : "asset",
      subject_id: useAccount ? account : f.resource_id,
      relation,
      value,
      audience: [],
      verify_by: new Date(now + 90 * 86400000).toISOString(),
      expires_at: new Date(now + 365 * 86400000).toISOString(),
    } as AddNoteRequest;
    add.mutate(request, { onSuccess: () => setSaved((s) => [...new Set([...s, relation])]) });
  }

  const input = "rounded border border-border-subtle bg-surface px-2 py-1 text-xs text-text focus:border-teal focus:outline-none";
  const button = "rounded border border-border-subtle px-2 py-1 text-[11px] text-teal hover:bg-teal/10 disabled:opacity-40";
  return (
    <div className="mt-3 space-y-3 rounded-lg border border-border-subtle bg-surface-2 p-3">
      <h3 className="text-xs font-medium text-text">Teach Vulngraph</h3>
      {missingEnvironment && !saved.includes("environment") && <div className="space-y-2">
        <p className="text-xs text-text-2">What environment is this resource/account?</p>
        <div className="flex flex-wrap gap-1.5">
          {([ ["Production", "prod"], ["Staging", "staging"], ["Dev", "dev"] ] as const).map(([name, value]) => (
            <button key={value} type="button" className={button} disabled={add.isPending} onClick={() => submit("environment", { label: value, tier: value }, envAccount)}>{name}</button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Custom environment name" placeholder="Custom name, e.g. sandbox" value={label} onChange={(e) => setLabel(e.target.value)} className={input} />
          <select aria-label="Environment risk tier" value={tier} onChange={(e) => setTier(e.target.value as Tier)} className={input}>
            <option value="prod">prod</option><option value="staging">staging</option><option value="dev">dev</option>
          </select>
          <button type="button" className={button} disabled={!labelValid || add.isPending} onClick={() => submit("environment", { label: label.trim(), tier }, envAccount)}>Save environment</button>
        </div>
        {account && <label className="flex items-center gap-1.5 text-[11px] text-text-3"><input type="checkbox" checked={envAccount} onChange={(e) => setEnvAccount(e.target.checked)} /> Apply to whole account</label>}
      </div>}
      {missingRepo && !saved.includes("deploys_from") && <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); if (!errors.repo && !errors.path && !add.isPending) submit("deploys_from", { repo: repo.trim(), ...(path.trim() ? { path: path.trim() } : {}) }, repoAccount); }}>
        <p className="text-xs text-text-2">Which repo deploys this?</p>
        <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Repository" placeholder="org/repo" value={repo} onChange={(e) => setRepo(e.target.value)} className={input} />
          <input aria-label="Repository path" placeholder="Path (optional)" value={path} onChange={(e) => setPath(e.target.value)} className={input} />
          <button type="submit" className={button} disabled={!!errors.repo || !!errors.path || add.isPending}>Save repo</button>
        </div>
        {path && errors.path && <p className="text-[11px] text-red">{errors.path}</p>}
        {account && <label className="flex items-center gap-1.5 text-[11px] text-text-3"><input type="checkbox" checked={repoAccount} onChange={(e) => setRepoAccount(e.target.checked)} /> Apply to whole account</label>}
      </form>}
      {add.isError && <p role="alert" className="text-[11px] text-red">{(add.error as Error).message}</p>}
      {saved.includes("environment") && <p role="status" className="text-[11px] text-teal">Saved — agents will see this environment claim on future lookups.</p>}
      {saved.includes("deploys_from") && <p role="status" className="text-[11px] text-teal">Saved — code-fix plans will use it after the next claim recheck (include a file path for file-level planning).</p>}
    </div>
  );
}
