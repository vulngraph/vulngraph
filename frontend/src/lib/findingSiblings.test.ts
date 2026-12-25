import { expect, test } from "vitest";
import type { Finding } from "./api";
import { foldSourceSiblings, siblingNote } from "./findingSiblings";

const group = { key: "Debian:13\u0000openssl\u00003.5.6-1", label: "openssl 3.5.6-1" };

function pkg(id: string, name: string, check: string, extra: Partial<Finding> = {}): Finding {
  return {
    id, source: "supply_chain", type: "vulnerable_dependency", severity: "high", score: 90, title: check,
    detected_at: "2026-12-01T00:00:00Z", enrichment_state: "current", score_band: "page", safety_class: "",
    must_fix_class: "routine", owner_source: "none", environment: "prod", suppression_known: true,
    resource_type: "package", resource_id: `pkg:deb/debian/${name}@3.5.6-1?distro=debian-13`, check_id: check,
    source_group: group, ...extra,
  } as Finding;
}

test("binary siblings of one source package and CVE fold into one row, counted", () => {
  const items = [
    pkg("a", "openssl", "CVE-2026-0001"),
    pkg("b", "libssl3t64", "CVE-2026-0001"),
    pkg("c", "openssl", "CVE-2026-0002"),
    pkg("d", "openssl-provider-legacy", "CVE-2026-0001"),
  ];
  const rows = foldSourceSiblings(items);
  expect(rows.map((r) => r.head.id)).toEqual(["a", "c"]);
  expect(rows[0].siblings.map((f) => f.id)).toEqual(["b", "d"]);
  expect(rows.reduce((n, r) => n + 1 + r.siblings.length, 0)).toBe(items.length);
  expect(siblingNote(rows[0])).toBe("also libssl3t64, openssl-provider-legacy — 3 binary packages of openssl 3.5.6-1");
  expect(siblingNote(rows[1])).toBe("");
});

test("no source group, a suppressed sibling or a resolved one stays its own row", () => {
  const rows = foldSourceSiblings([
    pkg("a", "openssl", "CVE-2026-0001"),
    pkg("b", "libssl3t64", "CVE-2026-0001", { is_suppressed: true }),
    pkg("c", "libssl3t64", "CVE-2026-0001", { resolved_at: "2026-12-02T00:00:00Z" }),
    pkg("d", "libcrypto", "CVE-2026-0001", { source_group: undefined }),
  ]);
  expect(rows.map((r) => r.head.id)).toEqual(["a", "b", "c", "d"]);
});
