import type { Finding } from "./api";

// SiblingRow is one list row: a finding and the binary-sibling findings folded
// into it — the same CVE on other binary packages of one source package at one
// version (libssl3t64 and openssl for openssl 3.5.6-1).
export interface SiblingRow {
  head: Finding;
  siblings: Finding[];
}

// foldSourceSiblings folds findings that share a source group (server-side,
// the Assets list's source package notion), a check id and a suppression and
// resolution standing into the first of them, keeping list order. A finding
// without a source group is a row of its own.
export function foldSourceSiblings(items: Finding[]): SiblingRow[] {
  const rows: SiblingRow[] = [];
  const heads = new Map<string, SiblingRow>();
  for (const f of items) {
    const g = f.source_group;
    if (!g || !f.check_id) {
      rows.push({ head: f, siblings: [] });
      continue;
    }
    const key = [g.key, f.check_id, f.is_suppressed ? "s" : "", f.resolved_at ? "r" : ""].join("\u0000");
    const row = heads.get(key);
    if (row) {
      row.siblings.push(f);
      continue;
    }
    const fresh = { head: f, siblings: [] };
    heads.set(key, fresh);
    rows.push(fresh);
  }
  return rows;
}

// siblingNote names what a folded row stands for: "also libssl3t64 and
// openssl-provider-legacy — 3 binary packages of openssl 3.5.6-1".
export function siblingNote(row: SiblingRow): string {
  if (row.siblings.length === 0) return "";
  const names = row.siblings.map((f) => f.resource_id?.split("/").pop()?.split("@")[0] ?? f.id);
  const label = row.head.source_group?.label ?? "one source package";
  return `also ${names.join(", ")} — ${row.siblings.length + 1} binary packages of ${label}`;
}
