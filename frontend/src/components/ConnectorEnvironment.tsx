import { useState } from "react";
import type { Connector, DeclaredEnvironment } from "../lib/api";
import { useSetConnectorEnvironment } from "../lib/queries";
import { Button, ErrorNote } from "./ui";
import { FormField, SuccessNote } from "./form";

type Stage = Exclude<DeclaredEnvironment, "">;
const STAGES: Stage[] = ["prod", "staging", "dev"];

// parseAccountLines reads one "account=environment" entry per line (blank
// lines and # comments skipped). The server validates again; this only gives
// the admin the line that is wrong before the save.
export function parseAccountLines(text: string): { accounts: Record<string, Stage>; error?: string } {
  const accounts: Record<string, Stage> = {};
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) continue;
    const [rawAcct, rawEnv, ...rest] = line.split("=");
    const acct = rawAcct?.trim() ?? "";
    const env = rawEnv?.trim() ?? "";
    if (rest.length > 0 || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(acct)) {
      return { accounts, error: `Line ${i + 1}: expected <account id>=<prod|staging|dev>.` };
    }
    if (!STAGES.includes(env as Stage)) {
      return { accounts, error: `Line ${i + 1}: "${env}" is not prod, staging or dev.` };
    }
    accounts[acct] = env as Stage;
  }
  return { accounts };
}

function accountLines(m: Record<string, string> | undefined): string {
  return Object.entries(m ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([acct, env]) => `${acct}=${env}`)
    .join("\n");
}

// ConnectorEnvironment is the environment section of a connector card: what
// the operator declared for everyone, and for an admin the form that changes
// it. A declaration is evidence the operator gave; the next sync stamps it on
// the connector's assets, below a resource's own environment tag.
export function ConnectorEnvironment({ connector: c, isAdmin }: { connector: Connector; isAdmin: boolean }) {
  const [open, setOpen] = useState(false);
  const accounts = Object.keys(c.account_environments ?? {}).length;
  const badge = c.environment
    ? accounts > 0 ? `${c.environment}, ${accounts} account${accounts === 1 ? "" : "s"} declared` : c.environment
    : accounts > 0 ? `${accounts} account${accounts === 1 ? "" : "s"} declared` : "not declared";

  return (
    <section aria-label="Environment" className="mt-3 rounded border border-border-subtle bg-surface px-2.5 py-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] uppercase text-text-3">
          Environment <span className="ml-1 rounded border border-border-subtle px-1.5 py-0.5 normal-case text-text-2">{badge}</span>
        </span>
        {isAdmin && (
          <Button onClick={() => setOpen((v) => !v)} aria-expanded={open}>
            {open ? "Hide environment" : "Declare environment"}
          </Button>
        )}
      </div>
      {!c.environment && accounts === 0 && (
        <p className="mt-1 text-[11px] text-text-3">
          Assets without an environment tag or namespace read as unknown, which is treated as production.
        </p>
      )}
      {isAdmin && open && <EnvironmentForm connector={c} onSaved={() => setOpen(false)} />}
    </section>
  );
}

function EnvironmentForm({ connector: c, onSaved }: { connector: Connector; onSaved: () => void }) {
  const set = useSetConnectorEnvironment();
  const [env, setEnv] = useState<DeclaredEnvironment>((c.environment ?? "") as DeclaredEnvironment);
  const [lines, setLines] = useState(accountLines(c.account_environments));
  const parsed = parseAccountLines(lines);

  return (
    <div className="mt-2 space-y-2 text-xs">
      <FormField
        as="select"
        label="Whole connector"
        value={env}
        onChange={(e) => { setEnv(e.target.value as DeclaredEnvironment); set.reset(); }}
        help="Applies to every asset this connector collects, unless the asset's account has its own entry or the asset carries its own environment tag."
      >
        <option value="">Not declared</option>
        {STAGES.map((s) => <option key={s} value={s}>{s}</option>)}
      </FormField>
      <FormField
        as="textarea"
        label="Per account"
        value={lines}
        placeholder={"123456789012=prod\nacme-dev-project=dev"}
        onChange={(e) => { setLines(e.target.value); set.reset(); }}
        help="One account id (AWS account, GCP project, Azure subscription) per line, as account=prod|staging|dev. An entry wins over the whole-connector value."
        error={parsed.error}
      />
      <Button
        variant="primary"
        disabled={!!parsed.error || set.isPending}
        onClick={() => set.mutate({ id: c.id, environment: env, account_environments: parsed.accounts }, { onSuccess: onSaved })}
      >
        {set.isPending ? "Saving…" : "Save environment"}
      </Button>
      <p className="text-[11px] text-text-3">The next sync applies it to the connector's assets and their findings.</p>
      {set.isSuccess && <SuccessNote message="Environment saved." />}
      {set.isError && <ErrorNote message={(set.error as Error).message} />}
    </div>
  );
}
