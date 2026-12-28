// Presentation of an asset's free-form metadata map: a curated, labelled set
// for people, and the internal bookkeeping (provenance stamps, snapshots,
// whole recorded documents) kept apart so the asset page can tuck it behind a
// disclosure instead of printing it as if it were a fact about the resource.

import { formatDateTime, stripVersionSuffix } from "./format";
import { humanize } from "./labels";

// A row is one value, or, for structured metadata (firewall rules, network
// interfaces, tunnel routes), one readable line per entry in items.
export type MetaRow = { key: string; label: string; value: string; mono: boolean; items?: string[] };

const LABELS: Record<string, string> = {
  access_key_age_days: "Access key age",
  access_key_last_used_days: "Access key last used",
  access_key_max_idle_days: "Access key longest idle",
  active_key_count: "Active access keys",
  created_days: "Created (days ago)",
  deploy_keys_write: "Deploy keys with write access",
  egress: "Egress rules",
  exec_role: "Execution role",
  group_policies: "Group policies",
  group_policies_complete: "Group policies read",
  image_id: "Image ID",
  ingress: "Ingress rules",
  last_used_days: "Last used (days ago)",
  network_interfaces: "Network interfaces",
  password_last_used_days: "Password last used",
  permission_boundary_arn: "Permission boundary",
  privilege_tier_source: "Privilege tier evidence",
  url_auth_type: "Function URL auth",
  url_qualifiers: "Function URL qualifiers",
};

// Policy lists (an IAM principal's own, and an IAM user's group policies)
// read as the names of their policies, not as their documents.
const POLICY_LIST_KEYS = new Set(["policies", "group_policies"]);

// Keys that are bookkeeping, or whole recorded documents, rather than facts a
// row can show.
const INTERNAL_KEYS = new Set(["context_repo_id", "organization_membership", "trust_policy"]);

// The CIEM admin signal's keys, which the page states as one Administrator
// row from the asset's own fields. They are bookkeeping only beside
// admin_known: a Google Workspace identity carries an is_admin of its own,
// a fact about the person that stays a row.
const ADMIN_SIGNAL_KEYS = new Set(["admin_denies", "admin_grant", "admin_known", "admin_unless_scp", "is_admin"]);

function isInternal(key: string, adminSignal: boolean): boolean {
  return key.startsWith("prov_") || key.endsWith("_snapshot") || INTERNAL_KEYS.has(key) || (adminSignal && ADMIN_SIGNAL_KEYS.has(key));
}

// Firewall rules (security group, NSG, NACL) read as "tcp 22 from
// 0.0.0.0/0". Other entries (Cloudflare tunnel routes, GCP network
// interfaces) read as their labelled fields.
const RULE_KEYS = new Set(["ingress", "egress"]);

const MONO_WORDS = new Set(["arn", "digest", "id", "ip", "link", "ref", "selector", "url"]);

function scalar(v: unknown): string {
  if (v === null || v === undefined || v === "") return "";
  if (Array.isArray(v)) return v.map(scalar).filter(Boolean).join(", ");
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function ruleLine(r: Record<string, unknown>): string | null {
  if (!("protocol" in r) && !("from_port" in r)) return null;
  const from = scalar(r.from_port);
  const to = scalar(r.to_port);
  const ports = from && to && from !== to ? `${from}-${to}` : from || to;
  const peers = scalar(r.cidrs ?? r.sources ?? r.source ?? r.cidr ?? r.ranges);
  const parts = [scalar(r.access), scalar(r.protocol) || "any", ports, peers && `from ${peers}`];
  if (r.priority !== undefined) parts.push(`priority ${scalar(r.priority)}`);
  return parts.filter(Boolean).join(" ");
}

// fieldWord names a field inside a line: lower case, acronyms kept
// ("external_ip" -> "external IP", "ip_range" -> "IP range").
function fieldWord(k: string): string {
  const h = humanize(k);
  return /^[A-Z][a-z]/.test(h) ? h.charAt(0).toLowerCase() + h.slice(1) : h;
}

function entryLine(e: unknown): string {
  if (e === null || typeof e !== "object" || Array.isArray(e)) return scalar(e);
  return Object.entries(e as Record<string, unknown>)
    .map(([k, v]) => [fieldWord(k), scalar(v)] as const)
    .filter(([, v]) => v !== "")
    .map(([k, v]) => `${k} ${v}`)
    .join(" · ");
}

// structuredItems reads a JSON metadata value as one line per entry, or null
// when the value is not JSON.
export function structuredItems(key: string, value: string): string[] | null {
  if (!/^\s*[[{]/.test(value)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return null;
  }
  const entries: unknown[] = Array.isArray(parsed)
    ? parsed
    : Object.entries(parsed as Record<string, unknown>).map(([k, v]) => ({ [k]: v }));
  return entries
    .map((e) => {
      const rule = RULE_KEYS.has(key) && e && typeof e === "object" && !Array.isArray(e)
        ? ruleLine(e as Record<string, unknown>)
        : null;
      return rule ?? entryLine(e);
    })
    .filter(Boolean);
}

// TYPE_LABELS name a key whose meaning depends on the asset type: an EC2
// instance's image_id is its AMI, a container image's is its digest.
const TYPE_LABELS: Record<string, Record<string, string>> = {
  image_id: { ec2_instance: "AMI", container_image: "Image digest" },
};

// metaLabel names a metadata key ("mfa_required_to_assume" -> "MFA required
// to assume"), by the asset's type where the key's meaning depends on it.
export function metaLabel(key: string, assetType?: string): string {
  return (assetType && TYPE_LABELS[key]?.[assetType]) || LABELS[key] || humanize(key);
}

// changeFieldLabel names a change-history field: "meta:package_type" is the
// package_type metadata key.
export function changeFieldLabel(field: string): string {
  return metaLabel(field.startsWith("meta:") ? field.slice(5) : field);
}

// isFirstRecorded reports a tag or metadata key no earlier sync recorded, as
// the server marks it (first_recorded). That is as often a collector that newly
// gathers the field ("Created at ∅ → 2026-10-07" on an instance created in
// October, or tags read for the first time) as a change to the resource, so it
// is shown as first recorded, never as a change.
export function isFirstRecorded(c: { first_recorded?: boolean }): boolean {
  return c.first_recorded === true;
}

// HISTORY_GAP_FIELD is the row the server writes for a sweep whose changes to
// the asset were not recorded: rows older than it may no longer be current.
export const HISTORY_GAP_FIELD = "history_gap";

export function isHistoryGap(c: { field: string }): boolean {
  return c.field === HISTORY_GAP_FIELD;
}

// changeCountLabel counts a change history's rows: changes, the fields first
// recorded beside them, and whether a sweep's changes went unrecorded.
export function changeCountLabel(changes: { field: string; first_recorded?: boolean }[]): string {
  const first = changes.filter(isFirstRecorded).length;
  const gaps = changes.filter(isHistoryGap).length;
  const real = changes.length - first - gaps;
  const parts = [];
  if (real > 0 || first === 0) parts.push(`${real} recent change${real !== 1 ? "s" : ""}`);
  if (first > 0) parts.push(`${first} field${first !== 1 ? "s" : ""} first recorded`);
  if (gaps > 0) parts.push("history incomplete");
  return parts.join(" · ");
}

export type LeafChange ={ path: string; old: string; new: string };

// jsonFieldDiff turns a change whose old and new values are both JSON objects
// into the leaves that differ ("levels[0].target_id: a → b"), so a change log
// row never shows two raw documents side by side. observed_at is when the
// document was read, not part of it, and is left out beside a real change.
// null when either value is not a JSON object.
export function jsonFieldDiff(oldValue: string, newValue: string): LeafChange[] | null {
  const before = parseObject(oldValue);
  const after = parseObject(newValue);
  if (!before || !after) return null;
  const a = flatten(before);
  const b = flatten(after);
  const changes: LeafChange[] = [];
  for (const path of new Set([...a.keys(), ...b.keys()])) {
    const o = a.get(path) ?? "";
    const n = b.get(path) ?? "";
    if (o !== n) changes.push({ path, old: o, new: n });
  }
  changes.sort((x, y) => x.path.localeCompare(y.path));
  const real = changes.filter((c) => !/(^|\.)observed_at$/.test(c.path));
  return real.length > 0 ? real : changes;
}

function parseObject(raw: string): Record<string, unknown> | null {
  if (!raw.startsWith("{")) return null;
  try {
    const v: unknown = JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function flatten(v: unknown, prefix = "", out = new Map<string, string>()): Map<string, string> {
  if (v !== null && typeof v === "object") {
    const entries = Array.isArray(v) ? v.map((x, i) => [`[${i}]`, x] as const) : Object.entries(v).map(([k, x]) => [k, x] as const);
    if (entries.length === 0) out.set(prefix, Array.isArray(v) ? "[]" : "{}");
    for (const [k, x] of entries) {
      flatten(x, k.startsWith("[") ? `${prefix}${k}` : prefix ? `${prefix}.${k}` : k, out);
    }
    return out;
  }
  out.set(prefix, typeof v === "string" ? v : JSON.stringify(v));
  return out;
}

// Values from these keys are our own enum vocabulary ("no_permission_data"),
// read with spaces. Every other value is shown verbatim: a snake_case value is
// as likely an identifier (a username, a role or database name) that someone
// copies, and rewriting it changes it.
const ENUM_KEYS = new Set([
  "account_check", "azure_identity_coverage", "collector_token_scope", "credential",
  "drift", "evidence", "privilege_tier_source", "scan_outcome",
]);

// An IAM user's access-key fields. With no active key the collector still
// writes age 0 and -1 sentinels for last use and idle time; none of them
// describes a key, so each reads as "no active key".
const ACCESS_KEY_FIELDS = new Set(["access_key_age_days", "access_key_last_used_days", "access_key_max_idle_days"]);

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/;

// metaValue makes a metadata value readable: known counters in words,
// timestamps in the app's date format, our own enum values without
// underscores, identifiers verbatim.
export function metaValue(key: string, value: string): string {
  if (key === "version" || key === "Version") return stripVersionSuffix(value);
  if (key === "password_last_used_days") {
    const n = parseInt(value, 10);
    if (n < 0) return "never logged in";
    if (n === 0) return "today";
    if (n === 1) return "yesterday";
    return `${n} days ago`;
  }
  if (key === "access_key_age_days") {
    const n = parseInt(value, 10);
    return n === 0 ? "< 1 day" : `${n} days old`;
  }
  if (key === "access_key_last_used_days") {
    const n = parseInt(value, 10);
    if (n < 0) return "never used";
    if (n === 0) return "today";
    if (n === 1) return "yesterday";
    return `${n} days ago`;
  }
  if (key === "access_key_max_idle_days") {
    const n = parseInt(value, 10);
    return n === 1 ? "1 day" : `${n} days`;
  }
  if (key === "active_key_count") {
    const n = parseInt(value, 10);
    return n === 0 ? "none" : `${n} active`;
  }
  if (POLICY_LIST_KEYS.has(key) && value.startsWith("[")) {
    try {
      const arr = JSON.parse(value) as Array<{ name?: string; arn?: string }>;
      return arr.map((p) => p.name ?? p.arn ?? "?").join(", ") || (key === "group_policies" ? "none" : value);
    } catch {
      return value;
    }
  }
  if (ISO_TIME.test(value)) return formatDateTime(value);
  if (ENUM_KEYS.has(key) && /^[a-z]+(_[a-z]+)+$/.test(value)) return value.replace(/_/g, " ");
  return value;
}

// presentMetadata splits metadata into labelled rows and raw internal
// entries. Empty values and the caller's hidden keys are dropped from both.
export function presentMetadata(
  meta: Record<string, string> | undefined,
  hidden: ReadonlySet<string> = new Set(),
  assetType?: string,
): { rows: MetaRow[]; raw: [string, string][] } {
  const rows: MetaRow[] = [];
  const raw: [string, string][] = [];
  const adminSignal = meta?.admin_known !== undefined;
  const noActiveKey = meta?.active_key_count === "0";
  for (const [key, value] of Object.entries(meta ?? {})) {
    if (!value || hidden.has(key)) continue;
    if (isInternal(key, adminSignal)) {
      raw.push([key, value]);
      continue;
    }
    const mono = key.split("_").some((w) => MONO_WORDS.has(w));
    const items = POLICY_LIST_KEYS.has(key) ? null : structuredItems(key, value);
    if (items) {
      rows.push({ key, label: metaLabel(key, assetType), value: items.length === 0 ? "none" : "", mono, items });
      continue;
    }
    const shown = noActiveKey && ACCESS_KEY_FIELDS.has(key) ? "no active key" : metaValue(key, value);
    rows.push({ key, label: metaLabel(key, assetType), value: shown, mono });
  }
  return { rows, raw };
}
