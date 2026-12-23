// Presentation of an asset's free-form metadata map: a curated, labelled set
// for people, and the internal bookkeeping (provenance stamps, snapshots, raw
// JSON documents) kept apart so the asset page can tuck it behind a
// disclosure instead of printing it as if it were a fact about the resource.

import { formatDateTime, stripVersionSuffix } from "./format";
import { humanize } from "./labels";

export type MetaRow = { key: string; label: string; value: string; mono: boolean };

const LABELS: Record<string, string> = {
  access_key_age_days: "Access key age",
  active_key_count: "Active access keys",
  created_days: "Created (days ago)",
  deploy_keys_write: "Deploy keys with write access",
  exec_role: "Execution role",
  image_id: "Image digest",
  last_used_days: "Last used (days ago)",
  password_last_used_days: "Password last used",
  permission_boundary_arn: "Permission boundary",
  privilege_tier_source: "Privilege tier evidence",
  url_auth_type: "Function URL auth",
  url_qualifiers: "Function URL qualifiers",
};

// Keys that are bookkeeping rather than facts about the resource.
const INTERNAL_KEYS = new Set(["context_repo_id", "organization_membership", "trust_policy"]);

function isInternal(key: string, value: string): boolean {
  if (key.startsWith("prov_") || key.endsWith("_snapshot") || INTERNAL_KEYS.has(key)) return true;
  // A JSON document is not readable as a row; policies is decoded below.
  return key !== "policies" && /^\s*[[{]/.test(value);
}

const MONO_WORDS = new Set(["arn", "digest", "id", "ip", "link", "ref", "selector", "url"]);

// metaLabel names a metadata key ("mfa_required_to_assume" -> "MFA required to assume").
export function metaLabel(key: string): string {
  return LABELS[key] ?? humanize(key);
}

// changeFieldLabel names a change-history field: "meta:package_type" is the
// package_type metadata key.
export function changeFieldLabel(field: string): string {
  return metaLabel(field.startsWith("meta:") ? field.slice(5) : field);
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/;

// metaValue makes a metadata value readable: known counters in words,
// timestamps in the app's date format, enum values without underscores.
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
  if (key === "active_key_count") {
    const n = parseInt(value, 10);
    return n === 0 ? "none" : `${n} active`;
  }
  if (key === "policies" && value.startsWith("[")) {
    try {
      const arr = JSON.parse(value) as Array<{ name?: string; arn?: string }>;
      return arr.map((p) => p.name ?? p.arn ?? "?").join(", ") || value;
    } catch {
      return value;
    }
  }
  if (ISO_TIME.test(value)) return formatDateTime(value);
  if (/^[a-z]+(_[a-z]+)+$/.test(value)) return value.replace(/_/g, " ");
  return value;
}

// presentMetadata splits metadata into labelled rows and raw internal
// entries. Empty values and the caller's hidden keys are dropped from both.
export function presentMetadata(
  meta: Record<string, string> | undefined,
  hidden: ReadonlySet<string> = new Set(),
): { rows: MetaRow[]; raw: [string, string][] } {
  const rows: MetaRow[] = [];
  const raw: [string, string][] = [];
  for (const [key, value] of Object.entries(meta ?? {})) {
    if (!value || hidden.has(key)) continue;
    if (isInternal(key, value)) {
      raw.push([key, value]);
      continue;
    }
    rows.push({
      key,
      label: metaLabel(key),
      value: metaValue(key, value),
      mono: key.split("_").some((w) => MONO_WORDS.has(w)),
    });
  }
  return { rows, raw };
}
