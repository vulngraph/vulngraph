import { useState } from "react";
import {
  connectorConfigKeys,
  connectorOptionalConfigKeys,
  kubernetesEKSConfigKeys,
  kubernetesEKSOptionalConfigKeys,
  type Connector,
  type ConnectorType,
} from "../lib/api";
import {
  useConnectors,
  useCreateConnector,
  useDeleteConnector,
  useIsAdmin,
  useSetConnectorEKSDiscovery,
  useSetConnectorMode,
  useSyncConnector,
} from "../lib/queries";
import { Button, Card, Empty, ErrorNote, Loading, StatusDot } from "../components/ui";
import { ConfirmButton, FormField, FormActions } from "../components/form";
import { timeAgo } from "../lib/format";
import { HEALTH_LABEL, HEALTH_TONE, countConnectorHealth, lastFullReads, syncFailureAdvice, type ConnectorHealth } from "../lib/connectorHealth";
import { ConnectorDiskScan } from "../components/ConnectorDiskScan";
import { ConnectorEnvironment } from "../components/ConnectorEnvironment";
import { UncoveredClusters } from "../components/KubernetesCoverage";
import { AwsOrgPanel, AwsOrgSetupGuide, GcpOrgSetupGuide, AzureTenantSetupGuide, generateExternalId } from "./AwsOrg";
import { KubernetesAccessGuide, KubernetesTestPanel } from "../components/KubernetesConnector";

// Rendered as the Connectors section inside Settings.
export function ConnectorsSection() {
  const { data, isLoading, isError, error } = useConnectors();
  const isAdmin = useIsAdmin();
  const [status, setStatus] = useState<ConnectorHealth | "">("");
  const [search, setSearch] = useState("");

  const all = data ?? [];
  // The same health Home counts "N/M connectors synced" with: a partial or
  // stale sync is not "ok" even though its sync_status is.
  const counts = countConnectorHealth(all);

  const q = search.trim().toLowerCase();
  const shown = all.filter(
    (c) =>
      (!status || c.health === status) &&
      (!q || c.name.toLowerCase().includes(q) || c.type.toLowerCase().includes(q)),
  );

  return (
    <div>
      {isAdmin && <CreateConnectorForm />}

      <UncoveredClusters />

      {all.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <div className="flex flex-wrap gap-1">
            <StatusBtn label={`all (${all.length})`} active={!status} onClick={() => setStatus("")} />
            {/* Keep the active filter's chip mounted even if its count drops to
                zero mid-session (e.g. the last errored connector recovers) —
                otherwise the filter goes silently unexplainable. */}
            {HEALTH_CHIPS.map(({ key, label }) =>
              (status === key || counts[key] > 0) && (
                <StatusBtn
                  key={key}
                  label={`${label} (${counts[key]})`}
                  active={status === key}
                  onClick={() => setStatus(status === key ? "" : key)}
                />
              ),
            )}
          </div>
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="search connectors…"
            className="flex-1 rounded border border-border-subtle bg-bg px-3 py-1.5 text-xs text-text outline-none focus:border-teal"
          />
        </div>
      )}

      {isLoading && <Loading />}
      {isError && <ErrorNote message={(error as Error).message} />}
      {data && data.length === 0 && <Empty message="No connectors configured." />}
      {!isLoading && all.length > 0 && shown.length === 0 && (
        <Empty
          message={
            status
              ? `No connectors currently match "${status}". Click the ${status} chip above (or "all") to clear the filter.`
              : "No connectors match."
          }
        />
      )}
      {shown.length > 0 && (
        // Cap height so the Settings sidebar nav stays reachable beside a long grid.
        <div className="max-h-[600px] overflow-y-auto rounded-lg pr-1 [scrollbar-width:thin]">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {shown.map((c) => (
              <ConnectorCard key={c.id} connector={c} isAdmin={isAdmin} parentName={all.find((parent) => parent.id === c.aws_connector_id)?.name} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

const HEALTH_CHIPS: { key: ConnectorHealth; label: string }[] = [
  { key: "ok", label: "ok" },
  { key: "in_progress", label: "in progress" },
  { key: "partial", label: "partial" },
  { key: "stale", label: "stale" },
  { key: "pending", label: "pending" },
  { key: "error", label: "errored" },
  { key: "interrupted", label: "interrupted" },
  { key: "disabled", label: "disabled" },
];

// partialAdvice is the next step under a partial sync, by its cause. A backlog
// is a budget alone with coverage behind: more sweeps read the rest, oldest
// first. Only a gap nobody classified as a budget needs a fix.
function partialAdvice(c: Pick<Connector, "partial_cause" | "type">): string {
  const parts = c.type === "github" ? "repositories" : "parts";
  if (c.partial_cause === "backlog") {
    return `What was read is stored; nothing outside it was retired. Only a time or rate budget cut this sync short, but some ${parts} have not been read in full for over 24 hours (or ever): the remaining ${parts} are read over the next sweeps, least recently read first.`;
  }
  return "What was read is stored; nothing outside it was retired. What was not read needs a fix (a permission, a failed read, a part too big for the sync's budget), not another sync.";
}

// SyncNote clamps a long note (every unread region is named) to three lines
// with a toggle to read it whole.
function SyncNote({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > 180;
  return (
    <>
      <span className={`${open ? "" : "line-clamp-3"} break-words text-text-2`}>{text}</span>
      {long && (
        <button type="button" onClick={() => setOpen(!open)} className="mt-0.5 text-teal hover:underline">
          {open ? "show less" : "show all"}
        </button>
      )}
    </>
  );
}

// FullReads says when each part (region, repository) was last read in full:
// the oldest and newest, with every part listed on request.
function FullReads({ connector }: { connector: Connector }) {
  const [open, setOpen] = useState(false);
  const reads = lastFullReads(connector);
  if (reads.kind === "unknown") {
    return <p className="mt-1 text-text-3">When each part was last read in full could not be loaded.</p>;
  }
  if (reads.kind === "none") {
    return <p className="mt-1 text-text-3">No part has been read in full yet.</p>;
  }
  return (
    <div className="mt-1 text-text-3">
      {reads.count === 1
        ? `${reads.oldest.scope} last read in full ${timeAgo(reads.oldest.read_at)}.`
        : reads.count > (connector.scope_reads ?? []).length
          ? `${reads.count} parts read in full; the oldest ${timeAgo(reads.oldest.read_at)} (${reads.oldest.scope}).`
          : `${reads.count} parts last read in full between ${timeAgo(reads.oldest.read_at)} (${reads.oldest.scope}) and ${timeAgo(reads.newest.read_at)}.`}
      {reads.count > 1 && (
        <button type="button" onClick={() => setOpen(!open)} className="ml-1 text-teal hover:underline">
          {open ? "hide parts" : reads.count > (connector.scope_reads ?? []).length ? `show the ${(connector.scope_reads ?? []).length} read longest ago` : "show each part"}
        </button>
      )}
      {open && (
        <ul className="mt-1 max-h-48 overflow-y-auto">
          {(connector.scope_reads ?? []).map((r) => (
            <li key={r.scope} className="break-words" title={new Date(r.read_at).toLocaleString()}>
              {r.scope}: {timeAgo(r.read_at)}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// notOfferedByWhat groups a connector's not-offered reads by what was not
// offered, each with the regions, in the server's (sorted) order.
function notOfferedByWhat(items: NonNullable<Connector["not_offered"]>): [string, string[]][] {
  const byWhat = new Map<string, string[]>();
  for (const n of items) byWhat.set(n.what, [...(byWhat.get(n.what) ?? []), n.region]);
  return [...byWhat.entries()].sort(([a], [b]) => a.localeCompare(b));
}

function StatusBtn({ label, active, onClick }: { label: string; active: boolean; onClick: () => void }) {
  return (
    <button onClick={onClick} className={`rounded px-2 py-1 text-[11px] ${active ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"}`}>
      {label}
    </button>
  );
}

// fieldControlKind maps a connector config key to the input control it needs:
// PEM/JSON blobs get a multi-line monospace textarea (matching AlertChannels'
// treatment of its token field for the single-line case), tokens/secrets get
// a masked single-line input, everything else is plain text.
function fieldControlKind(key: string): "textarea" | "password" | "text" {
  if (key.endsWith("_pem") || key.endsWith("_json")) return "textarea";
  if (key.endsWith("_token") || key.endsWith("_secret") || key.endsWith("_password") || key.includes("secret_access")) return "password";
  return "text";
}

function ConnectorCard({ connector: c, isAdmin, parentName }: { connector: Connector; isAdmin: boolean; parentName?: string }) {
  const sync = useSyncConnector();
  const del = useDeleteConnector();
  const setMode = useSetConnectorMode();

  const isReadWrite = c.mode === "read_write";

  return (
    <div
      className={`rounded-lg border p-4 ${
        !c.enabled
          ? "border-border-subtle bg-surface-2 opacity-60"
          : isReadWrite
            ? "border-teal/30 bg-teal/5"
            : "border-border-subtle bg-surface-2"
      }`}
    >
      <div className="flex items-center justify-between">
        <span className="text-sm text-text">{c.name}</span>
        <div className="flex items-center gap-1.5">
          {!c.enabled && (
            <span className="rounded border border-border-subtle px-1.5 py-0.5 text-[11px] uppercase text-text-3">
              disabled
            </span>
          )}
          {/* Mode badge — teal for read_write, muted for read_only */}
          <span className={`rounded border px-1.5 py-0.5 text-[11px] uppercase ${
            isReadWrite
              ? "border-teal/30 bg-teal/10 text-teal"
              : "border-border-subtle text-text-3"
          }`}>
            {isReadWrite ? "read/write" : "read only"}
          </span>
          <span className="rounded border border-border-subtle px-1.5 py-0.5 text-[11px] uppercase text-text-3">
            {c.type}
          </span>
        </div>
      </div>
      {c.aws_connector_id && <p className="mt-2 text-[11px] text-text-3">Managed EKS child · AWS connector: {parentName ?? c.aws_connector_id}</p>}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {/* The dot is the connector's health, not its raw sync_status: an ok
              sync that left unread scopes or a missing permission is partial. */}
          <StatusDot tone={HEALTH_TONE[c.health]} label={HEALTH_LABEL[c.health]} />
        </div>
        <div
          className="text-right text-[11px] text-text-3"
          title={c.last_success_at ? new Date(c.last_success_at).toLocaleString() : undefined}
        >
          {/* last_success_at (not last_synced_at) is the last time sync actually
              completed without error — the attempt time is secondary/less
              prominent, and only shown when it differs from the success time. */}
          <div>{c.last_success_at ? `synced ${timeAgo(c.last_success_at)}` : "never synced"}</div>
          {c.last_synced_at && c.last_synced_at !== c.last_success_at && (
            <div title={new Date(c.last_synced_at).toLocaleString()}>
              last attempt {timeAgo(c.last_synced_at)}
            </div>
          )}
        </div>
      </div>
      {c.sync_status === "pending" && !c.last_synced_at && (
        <p className="mt-1.5 text-[11px] text-amber">
          Waiting for first sync — click &quot;Sync now&quot; or wait for the next scheduled sweep.
        </p>
      )}
      {c.sync_error && c.sync_status === "ok" && c.health === "in_progress" && (
        <div className="mt-2 rounded border border-[var(--st-med-bd)] bg-[var(--st-med-bg)] px-2.5 py-1.5 text-[11px]">
          <span className="font-medium text-[var(--st-med-fg)]">In progress: </span>
          <SyncNote text={c.sync_error} />
          <p className="mt-1 text-text-3">
            {c.partial_cause === "unreachable"
              ? "Only a time budget or regions unreachable from the collector's network left this sync partial; what was read is current."
              : "Only a time or rate budget left this sync partial: what was read is current, and the next sync continues with the rest."}
          </p>
          <FullReads connector={c} />
        </div>
      )}
      {c.sync_error && c.sync_status === "ok" && c.health !== "in_progress" && (
        <div className="mt-2 rounded border border-[var(--st-crit-bd)] bg-[var(--st-crit-bg)] px-2.5 py-1.5 text-[11px]">
          <span className="font-medium text-[var(--st-crit-fg)]">Partial sync: </span>
          <SyncNote text={c.sync_error} />
          <p className="mt-1 text-text-3">{partialAdvice(c)}</p>
          <FullReads connector={c} />
        </div>
      )}
      {((c.unreachable_regions?.length ?? 0) > 0 || (c.excluded_regions?.length ?? 0) > 0) && (
        <div className="mt-2 rounded border border-[var(--st-med-bd)] bg-[var(--st-med-bg)] px-2.5 py-1.5 text-[11px]" data-testid="coverage-gap">
          <span className="font-medium text-[var(--st-med-fg)]">Coverage gap: </span>
          {(c.unreachable_regions?.length ?? 0) > 0 && (
            <span>
              excluded as unreachable: {c.unreachable_regions?.join(", ")} (unreachable from the collector&apos;s
              network on every sync for over 24 hours; fix its egress, or add it to excluded_regions in the
              connector&apos;s settings to leave it out for good).{" "}
            </span>
          )}
          {(c.excluded_regions?.length ?? 0) > 0 && (
            <span>excluded by an admin: {c.excluded_regions?.join(", ")}. </span>
          )}
          <p className="mt-1 text-text-3">
            Syncs do not read these regions, so nothing in them is collected now and no control passes over them;
            inventory read there before stays as last known and is not retired. Posture names them beside every result
            for this cloud. The rest of the account is read and reconciled as usual.
          </p>
        </div>
      )}
      {(c.not_offered?.length ?? 0) > 0 && (
        <div className="mt-2 rounded border border-border-subtle px-2.5 py-1.5 text-[11px] text-text-3" data-testid="not-offered">
          <span className="font-medium text-text-2">N/A, not offered in the region: </span>
          {notOfferedByWhat(c.not_offered ?? []).map(([what, regions]) => `${what} (${regions.join(", ")})`).join("; ")}.
          <p className="mt-1">
            AWS does not run these there, so there is nothing to read: neither a coverage gap nor a clean read, and no
            control counts them as checked. A denied read is never listed here; it stays in the sync note.
          </p>
        </div>
      )}
      {/* A streak recorded before partial syncs carried a note: never an empty explanation. */}
      {!c.sync_error && c.partially_stale && (
        <p className="mt-2 text-[11px] text-[var(--st-crit-fg)]">
          Partial sync: recent syncs keep finishing partial, and the collector did not report why.
        </p>
      )}
      {c.sync_status === "interrupted" && (
        <div className="mt-2 rounded border border-[var(--st-med-bd)] bg-[var(--st-med-bg)] px-2.5 py-1.5 text-[11px]">
          <span className="font-medium text-[var(--st-med-fg)]">Interrupted, retrying: </span>
          {c.sync_error && <SyncNote text={c.sync_error} />}
          <p className="mt-1 text-text-3">
            A worker restart (a deploy) cut this sync off. It is not a failure and not a success: the last
            successful sync time above is unchanged, the next sweep retries it, and a second interruption in a row
            shows as an error.
          </p>
        </div>
      )}
      {c.sync_error && c.sync_status !== "ok" && c.sync_status !== "interrupted" && (
        <div className="mt-2 rounded border border-[var(--st-crit-bd)] bg-[var(--st-crit-bg)] px-2.5 py-1.5 text-[11px]">
          <span className="font-medium text-[var(--st-crit-fg)]">Sync failed: </span>
          <SyncNote text={c.sync_error} />
          <p className="mt-1 text-text-3">{syncFailureAdvice(c.sync_error)}</p>
        </div>
      )}
      {(c.type === "aws_org" || c.type === "gcp_org" || c.type === "azure_tenant") && <AwsOrgPanel connector={c} isAdmin={isAdmin} />}
      {c.type === "kubernetes" && isAdmin && <KubernetesTestPanel connector={c} />}
      {c.type === "aws" && <ConnectorEKSDiscovery connector={c} isAdmin={isAdmin} />}
      <ConnectorDiskScan connector={c} isAdmin={isAdmin} />
      <ConnectorEnvironment connector={c} isAdmin={isAdmin} />
      {isAdmin && (
        <div className="mt-3 space-y-1.5">
          <div className="flex flex-wrap gap-1.5">
            <Button onClick={() => sync.mutate(c.id)} disabled={sync.isPending}>
              {sync.isPending ? "Syncing…" : "Sync now"}
            </Button>
            {/* Mode toggle — read_only ↔ read_write */}
            <Button
              onClick={() => setMode.mutate({ id: c.id, mode: isReadWrite ? "read_only" : "read_write" })}
              disabled={setMode.isPending}
              title={isReadWrite ? "Downgrade to read-only (disables executor actions)" : "Upgrade to read/write (enables executor actions — ensure IAM has write permissions first)"}
            >
              {setMode.isPending ? "Updating…" : isReadWrite ? "Set read-only" : "Enable read/write"}
            </Button>
            <ConfirmButton label="Delete" verb="delete" onConfirm={() => del.mutate(c.id)} isPending={del.isPending} />
          </div>
          {sync.isError && <ErrorNote message={(sync.error as Error).message} />}
          {setMode.isError && <ErrorNote message={(setMode.error as Error).message} />}
          {del.isError && <ErrorNote message={(del.error as Error).message} />}
        </div>
      )}
    </div>
  );
}

function ConnectorEKSDiscovery({ connector: c, isAdmin }: { connector: Connector; isAdmin: boolean }) {
  const setEKS = useSetConnectorEKSDiscovery();
  const [editingCIDRs, setEditingCIDRs] = useState(false);
  const [cidrsInput, setCidrsInput] = useState(c.eks_endpoint_allow_cidrs ?? "");
  const enabled = Boolean(c.discover_eks);
  const allowCIDRs = c.eks_endpoint_allow_cidrs ?? "";

  return (
    <section aria-label="EKS discovery" className="mt-3 rounded border border-border-subtle bg-surface px-2.5 py-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] uppercase text-text-3">
          EKS discovery:{" "}
          <span className="ml-1 rounded border border-border-subtle px-1.5 py-0.5 normal-case text-text-2">
            {enabled ? "On" : "Off"}
          </span>
        </span>
        {isAdmin && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              aria-pressed={enabled}
              disabled={setEKS.isPending}
              onClick={() => setEKS.mutate({ id: c.id, enabled: !enabled, eks_endpoint_allow_cidrs: allowCIDRs })}
            >
              {setEKS.isPending ? "Updating…" : enabled ? "Turn off" : "Turn on"}
            </Button>
            <Button
              aria-expanded={editingCIDRs}
              onClick={() => {
                if (!editingCIDRs) setCidrsInput(allowCIDRs);
                setEditingCIDRs((v) => !v);
                setEKS.reset();
              }}
            >
              {editingCIDRs ? "Hide CIDRs" : "Allow CIDRs"}
            </Button>
          </div>
        )}
      </div>
      {allowCIDRs && !editingCIDRs && (
        <p className="mt-1 text-[11px] text-text-3">
          Private endpoint CIDRs: <span className="font-mono text-text-2">{allowCIDRs}</span>
        </p>
      )}
      {isAdmin && editingCIDRs && (
        <div className="mt-2 space-y-2 text-xs">
          <FormField
            label="eks_endpoint_allow_cidrs (optional)"
            value={cidrsInput}
            placeholder="10.0.0.0/8, 172.16.0.0/12"
            onChange={(e) => { setCidrsInput(e.target.value); setEKS.reset(); }}
            help="Comma-separated CIDR prefixes or IPs allowed for private EKS API endpoints; leave empty to clear."
          />
          <Button
            variant="primary"
            disabled={setEKS.isPending}
            onClick={() =>
              setEKS.mutate(
                { id: c.id, enabled, eks_endpoint_allow_cidrs: cidrsInput },
                { onSuccess: () => setEditingCIDRs(false) },
              )
            }
          >
            {setEKS.isPending ? "Saving…" : "Save CIDRs"}
          </Button>
        </div>
      )}
      {setEKS.isError && <ErrorNote message={(setEKS.error as Error).message} />}
    </section>
  );
}

const connectorTypes: ConnectorType[] = ["aws", "aws_org", "gcp", "gcp_org", "azure", "azure_tenant", "oci", "kubernetes", "cloudflare", "github", "okta", "google_workspace", "demo"];

// initialConfig pre-fills what the form can choose for the operator: an
// aws_org connector gets a fresh random ExternalId to paste into the StackSet.
function initialConfig(type: ConnectorType): Record<string, string> {
  return type === "aws_org" ? { external_id: generateExternalId() } : {};
}

function CreateConnectorForm() {
  const create = useCreateConnector();
  const [open, setOpen] = useState(false);
  const [type, setType] = useState<ConnectorType>("aws");
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  // A kubernetes connector reads the cluster Vulngraph runs in, or (eks) an
  // EKS cluster from outside it.
  const [k8sAccess, setK8sAccess] = useState<"in_cluster" | "eks">("in_cluster");
  const eks = type === "kubernetes" && k8sAccess === "eks";

  const keys = eks ? kubernetesEKSConfigKeys : connectorConfigKeys[type];
  const optionalKeys = [...(eks ? kubernetesEKSOptionalConfigKeys : (connectorOptionalConfigKeys[type] ?? []))];
  if (!["demo", "aws_org", "gcp_org", "azure_tenant"].includes(type)) optionalKeys.push("change_event_secret");

  function reset() {
    setName("");
    setConfig({});
    setType("aws");
    setK8sAccess("in_cluster");
    setOpen(false);
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const required = Object.fromEntries(keys.map((k) => [k, config[k] ?? ""]));
    // Optional keys are sent only when filled, so an empty webhook_secret isn't
    // stored as a blank value.
    const optional = Object.fromEntries(
      optionalKeys.filter((k) => config[k]).map((k) => [k, config[k]]),
    );
    const mode: Record<string, string> = eks ? { mode: "eks" } : type === "aws" && config.discover_eks === "true" ? { discover_eks: "true" } : {};
    create.mutate({ type, name, config: { ...required, ...optional, ...mode } }, { onSuccess: reset });
  }

  if (!open) {
    return (
      <div className="mb-4">
        <Button variant="primary" onClick={() => setOpen(true)}>
          Add connector
        </Button>
      </div>
    );
  }

  function fieldControl(k: string, required: boolean) {
    const kind = fieldControlKind(k);
    const label = required ? k : `${k} (optional)`;
    if (kind === "textarea") {
      return (
        <FormField
          key={k}
          label={label}
          as="textarea"
          value={config[k] ?? ""}
          onChange={(e) => setConfig((prev) => ({ ...prev, [k]: e.target.value }))}
          required={required}
        />
      );
    }
    return (
      <FormField
        key={k}
        label={label}
        type={kind === "password" ? "password" : "text"}
        value={config[k] ?? ""}
        onChange={(e) => setConfig((prev) => ({ ...prev, [k]: e.target.value }))}
        required={required}
      />
    );
  }

  return (
    <Card className="mb-4">
      <form onSubmit={submit} className="space-y-3">
        <FormField
          as="select"
          label="Provider"
          value={type}
          onChange={(e) => {
            const next = e.target.value as ConnectorType;
            setType(next);
            setConfig(initialConfig(next));
          }}
        >
          {connectorTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </FormField>
        <FormField label="Name" value={name} onChange={(e) => setName(e.target.value)} required />
        {type === "aws_org" && (
          <AwsOrgSetupGuide
            externalId={config.external_id ?? ""}
            onRegenerate={() => setConfig((prev) => ({ ...prev, external_id: generateExternalId() }))}
          />
        )}
        {type === "gcp_org" && <GcpOrgSetupGuide />}
        {type === "azure_tenant" && <AzureTenantSetupGuide />}
        {type === "kubernetes" && (
          <>
            <FormField
              as="select"
              label="Access"
              value={k8sAccess}
              onChange={(e) => {
                setK8sAccess(e.target.value as "in_cluster" | "eks");
                setConfig({});
              }}
            >
              <option value="in_cluster">in-cluster (Vulngraph runs in this cluster)</option>
              <option value="eks">EKS, read from outside the cluster</option>
            </FormField>
            {eks && <KubernetesAccessGuide />}
          </>
        )}
        {type === "aws" && (
          <div>
            <label className="flex items-center gap-2 text-sm text-text">
              <input type="checkbox" checked={config.discover_eks === "true"} onChange={(e) => setConfig((prev) => ({ ...prev, discover_eks: e.target.checked ? "true" : "" }))} />
              Auto-discover EKS clusters
            </label>
            <p className="mt-1 text-xs text-text-3">Creates a read-only Kubernetes (EKS) child connector for each EKS cluster discovered in this account using the same IAM role. Requires an EKS Access Entry (e.g. AmazonEKSAdminViewPolicy) and API-server network reachability.</p>
          </div>
        )}
        {keys.map((k) => fieldControl(k, true))}
        {optionalKeys.map((k) => fieldControl(k, false))}
        {create.isError && <ErrorNote message={(create.error as Error).message} />}
        <FormActions submitLabel="Create" onCancel={reset} isPending={create.isPending} type="submit" />
      </form>
    </Card>
  );
}
