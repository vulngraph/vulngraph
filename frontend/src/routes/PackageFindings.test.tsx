import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { hasPackageList, packageFindingsSummary } from "../lib/locations";
import type { PackageFindingsRollup } from "../lib/api";

const IMAGE = "image/sha256:aaaaaaaaaaaaaaaaaaaa";
const imagePath = `/api/assets/${encodeURIComponent(IMAGE)}`;

const imageAsset = {
  id: IMAGE,
  name: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app:1.0",
  type: "container_image",
  provider: "aws",
  region: "eu-west-1",
  account_id: "111122223333",
  graph_base_score: 0, risk_known: true, finding_count: 0, max_score: 0,
  last_seen: "2026-06-10T00:00:00Z",
  environment: "unknown",
  environment_source: "",
};

const rollup: PackageFindingsRollup = {
  asset_id: IMAGE,
  asset_type: "container_image",
  packages_count: 312,
  packages_truncated: false,
  inventory_known: true,
  cve_matchable: true,
  count_at_least: false,
  lower_bound_reasons: [],
  top_suppressed_count: 0,
  suppressed_known: true,
  total: 14,
  by_severity: { critical: 2, high: 5, medium: 7 },
  known_exploited_count: 3,
  kev_known: true,
  kev_refreshed_at: null,
  unscored_count: 0,
  max_score: 92,
  max_score_band: "page",
  top: [
    {
      id: "f-1",
      title: "CVE-2026-0001 in example-lib",
      package_id: "pkg:pypi/example-lib@1.2.0",
      package: "example-lib",
      version: "1.2.0",
      fixed_version: "1.2.5",
      severity: "critical",
      score: 92,
      score_known: true,
      score_band: "page",
      known_exploited: true,
      suppression_known: true,
      is_suppressed: false,
      exception_expired: false,
    },
  ],
};

function imagePage(packageFindings: () => Response | Promise<Response>) {
  server.use(
    meHandler("viewer"),
    http.get(imagePath, () => HttpResponse.json(imageAsset)),
    http.get(`${imagePath}/package-findings`, packageFindings),
    http.get(`${imagePath}/blast-radius`, () => HttpResponse.json({ seed_id: IMAGE, max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [imageAsset], edges: [] })),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get(`${imagePath}/changes`, () => HttpResponse.json({ changes: [] })),
  );
}

test("an image page shows the findings on its packages, with the top list linked", async () => {
  imagePage(() => HttpResponse.json(rollup));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText("14 findings on its packages (3 KEV)")).toBeInTheDocument();
  const link = await screen.findByRole("link", { name: "CVE-2026-0001 in example-lib" });
  expect(screen.queryByText("suppressed")).not.toBeInTheDocument();
  expect(link).toHaveAttribute("href", "/investigate/findings/f-1");
  expect(screen.getByText(/fixed in 1\.2\.5/)).toBeInTheDocument();
  expect(screen.getByText("Findings on its packages")).toBeInTheDocument();
});

test("a failed package-findings read is unknown, never 0 findings", async () => {
  imagePage(() => HttpResponse.json({ type: "about:blank", title: "unavailable", status: 503, detail: "boom" }, { status: 503 }));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText(/Unknown how many findings are on this asset's packages/)).toBeInTheDocument();
  expect(screen.queryByText(/0 findings/)).not.toBeInTheDocument();
});

test("a truncated read says at least", async () => {
  imagePage(() => HttpResponse.json({ ...rollup, packages_truncated: true, count_at_least: true, lower_bound_reasons: ["packages_truncated"] }));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText("at least 14 findings on its packages (3 KEV)")).toBeInTheDocument();
  expect(screen.getByText(/Only the first 312 packages were read/)).toBeInTheDocument();
});

test("a package page does not ask for package findings", async () => {
  expect(hasPackageList("package")).toBe(false);
  expect(hasPackageList("container_image")).toBe(true);
  expect(hasPackageList("ec2_instance")).toBe(true);
  expect(hasPackageList(undefined)).toBe(false);
});

test("a suppressed top finding is marked, and an unknown standing says so", async () => {
  const top = rollup.top[0];
  imagePage(() => HttpResponse.json({ ...rollup, top: [{ ...top, is_suppressed: true }, { ...top, id: "f-2", title: "CVE-2026-0002", suppression_known: false }] }));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText("suppressed")).toBeInTheDocument();
  expect(screen.getByText("suppression unknown")).toBeInTheDocument();
});

test("an unscored top finding is marked unscored, not left to read as the lowest risk", async () => {
  const top = rollup.top[0];
  imagePage(() => HttpResponse.json({ ...rollup, top: [top, { ...top, id: "f-2", title: "CVE-2026-0002", score: 0, score_known: false }] }));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText("score not current")).toBeInTheDocument();
  expect(screen.getAllByText("score not current")).toHaveLength(1);
});

test("with no KEV catalog behind the flags, the KEV count reads not checked, never 0 KEV", () => {
  const text = packageFindingsSummary({ ...rollup, known_exploited_count: 0, kev_known: false, kev_unknown_reason: "kev_feed_disabled" });
  expect(text).toBe("14 findings on its packages (KEV not checked)");
});

const empty: PackageFindingsRollup ={ ...rollup, total: 0, known_exploited_count: 0, by_severity: {}, max_score: 0, top: [] };

test("zero findings with any reason for a lower bound is unknown, never 0 findings", () => {
  for (const reason of ["inventory_unknown", "cve_not_matchable", "coverage_gap", "packages_truncated"] as const) {
    const text = packageFindingsSummary({ ...empty, count_at_least: true, lower_bound_reasons: [reason] });
    expect(text).toMatch(/^Unknown/);
    expect(text).not.toMatch(/0 findings/);
  }
  expect(packageFindingsSummary({ ...empty, count_at_least: true, lower_bound_reasons: ["coverage_gap"] })).toContain("some of its packages were not matched");
  expect(packageFindingsSummary(empty)).toBe("0 findings on its packages (0 KEV)");
});

test("a failed-to-match image shows unknown on the page, not a zero", async () => {
  imagePage(() => HttpResponse.json({ ...empty, count_at_least: true, lower_bound_reasons: ["coverage_gap"] }));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);
  expect(await screen.findByText(/Unknown — the findings on its packages were not measured/)).toBeInTheDocument();
  expect(screen.queryByText(/0 findings/)).not.toBeInTheDocument();
});
