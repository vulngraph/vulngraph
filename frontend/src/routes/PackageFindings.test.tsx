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
  risk_score: 0,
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
  count_at_least: false,
  total: 14,
  by_severity: { critical: 2, high: 5, medium: 7 },
  known_exploited_count: 3,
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
      score_band: "page",
      known_exploited: true,
    },
  ],
};

function imagePage(packageFindings: () => Response | Promise<Response>) {
  server.use(
    meHandler("viewer"),
    http.get(imagePath, () => HttpResponse.json(imageAsset)),
    http.get(`${imagePath}/package-findings`, packageFindings),
    http.get(`${imagePath}/blast-radius`, () => HttpResponse.json({ seed_id: IMAGE, max_depth: 3, truncated: false, assets: [imageAsset], edges: [] })),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get(`${imagePath}/changes`, () => HttpResponse.json({ changes: [] })),
  );
}

test("an image page shows the findings on its packages, with the top list linked", async () => {
  imagePage(() => HttpResponse.json(rollup));
  renderApp(`/investigate/assets/${encodeURIComponent(IMAGE)}`);

  expect(await screen.findByText("14 findings on its packages (3 KEV)")).toBeInTheDocument();
  const link = await screen.findByRole("link", { name: "CVE-2026-0001 in example-lib" });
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
  imagePage(() => HttpResponse.json({ ...rollup, packages_truncated: true, count_at_least: true }));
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

test("zero findings over an unknown inventory is unknown, and over a known one is a real zero", () => {
  const empty = { ...rollup, total: 0, known_exploited_count: 0, by_severity: {}, max_score: 0, top: [] };
  expect(packageFindingsSummary({ ...empty, inventory_known: false, count_at_least: true })).toMatch(/^Unknown/);
  expect(packageFindingsSummary({ ...empty, inventory_known: true })).toBe("0 findings on its packages (0 KEV)");
});
