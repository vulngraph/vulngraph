import { expect, test } from "vitest";
import { boundReasons } from "./locations";
import type { PackageFindingsRollup } from "./api";

const rollup = (cve_gap?: string): PackageFindingsRollup => ({
  asset_id: "i-1", asset_type: "ec2_instance", packages_count: 10, packages_truncated: false, inventory_known: true,
  cve_matchable: false, cve_gap, count_at_least: true, lower_bound_reasons: ["cve_not_matchable"],
  total: 5, by_severity: {}, known_exploited_count: 0, kev_known: true, kev_refreshed_at: null, top_suppressed_count: 0, suppressed_known: true, unscored_count: 0, max_score: 0, top: [],
});

// Each package_cve_gap names its own gap: the fixes differ, so one sentence
// for all of them sent the operator after the wrong one.
test.each([
  ["no_source_package_names", "binary package names only"],
  ["eol_distro", "past end of life"],
  ["no_advisory_source", "no advisory feed"],
  ["unknown_release", "release could not be read"],
  ["advisory_source_disabled", "switched off"],
  ["package_db_unread", "package database could not be read"],
  ["scan_incomplete", "before reading every layer"],
  [undefined, "cannot all be matched"],
])("cve gap %s", (gap, want) => {
  const [reason] = boundReasons(rollup(gap));
  expect(reason).toContain(want);
  if (gap !== "no_advisory_source") expect(reason).not.toContain("no advisory feed");
});
