import { http, HttpResponse } from "msw";
import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { blastHeading, blastWalkDirection, emptyBlastNotice, imageLabel, installProbe, installedSummary, reachers, runningLabel } from "../lib/locations";
import { provenanceLabel } from "../components/InstalledIn";

const PKG = "pkg:pypi/example-lib@1.2.0";
const pkgPath = `/api/assets/${encodeURIComponent(PKG)}`;

// The package row as the live inventory writes it: one provider, one account
// and one image_ref, none of which describe the package itself.
const pkgAsset = {
  id: PKG,
  name: "example-lib",
  type: "package",
  provider: "kubernetes",
  region: "global",
  graph_base_score: 90, risk_known: true, finding_count: 0, max_score: 0,
  last_seen: "2026-06-10T00:00:00Z",
  environment: "unknown",
  environment_source: "",
  metadata: { image_ref: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app", version: "1.2.0", provider_as_of: "2026-06-09T00:00:00Z" },
};

const runningImage = {
  id: "image/sha256:aaaaaaaaaaaaaaaaaaaa",
  repository: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/example/app",
  tag: "1.0",
  digest: "sha256:aaaaaaaaaaaaaaaaaaaa",
  account_id: "111122223333",
  region: "eu-west-1",
  provider: "aws",
  in_registry: true,
  in_registry_known: true,
  running_count: 2,
  running_known: true,
  running: [{ id: "pod/1", type: "k8s_pod", name: "app-1", cluster: "prod-cluster", namespace: "web" }],
  owner_known: true,
  owners: [{ id: "repo/example/app", name: "example/app", provenance: "image_ref", confidence: "medium" }],
};
const registryImage = {
  id: "image/sha256:bbbbbbbbbbbbbbbbbbbb",
  repository: "444455556666.dkr.ecr.eu-west-1.amazonaws.com/example/other",
  tag: "",
  digest: "sha256:bbbbbbbbbbbbbbbbbbbb",
  account_id: "444455556666",
  region: "eu-west-1",
  provider: "aws",
  in_registry: true,
  in_registry_known: true,
  running_count: 0,
  running_known: true,
  running: [],
  owner_known: false,
  owners: [],
  owner_reason: "no workflow, compose file or other file naming this image path was found in the 40 repositories it read (9 not read); the image has no tag to match to a commit; its OCI source label (org.opencontainers.image.source) names no GitHub repository",
};

const locations = {
  asset_id: PKG,
  image_count: 2,
  running_image_count: 1,
  accounts: ["111122223333", "444455556666"],
  truncated: false,
  running_truncated: false,
  other_runner_count: 0,
  other_runners_known: true,
  other_runners_at_least: false,
  images: [runningImage, registryImage],
};

function blastEmpty() {
  return HttpResponse.json({ seed_id: PKG, max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [pkgAsset], edges: [] });
}

function packagePage(opts: { locations: () => Response | Promise<Response>; blast?: () => Response | Promise<Response> }) {
  server.use(
    meHandler("viewer"),
    http.get(pkgPath, () => HttpResponse.json(pkgAsset)),
    http.get(`${pkgPath}/locations`, opts.locations),
    http.get(`${pkgPath}/blast-radius`, opts.blast ?? blastEmpty),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get(`${pkgPath}/changes`, () => HttpResponse.json({ changes: [] })),
  );
}

test("a package page shows where it is installed instead of a provider, account and one image_ref", async () => {
  packagePage({ locations: () => HttpResponse.json(locations) });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  expect(await screen.findByRole("heading", { name: "example-lib" })).toBeInTheDocument();
  const row = await screen.findByText("Installed in 2 images across 2 accounts (1 running)");
  expect(row).toBeInTheDocument();
  expect(screen.queryByText("kubernetes")).not.toBeInTheDocument();
  // The only "Account" left is the table's column header, not a Details row.
  expect(screen.getAllByText("Account")).toHaveLength(1);
  expect(screen.getByText("Account").tagName).toBe("TH");
  expect(screen.queryByText("Cluster")).not.toBeInTheDocument();
  expect(screen.queryByText(/dkr\.ecr.*example\/app$/)).not.toBeInTheDocument();
  expect(screen.queryByText("Image ref")).not.toBeInTheDocument();
  expect(screen.queryByText("Provider as of")).not.toBeInTheDocument();
  // The version is still the package's own fact.
  expect(screen.getByText("1.2.0")).toBeInTheDocument();
});

test("the Installed in table lists each image with its digest, account, running state and source repository", async () => {
  packagePage({ locations: () => HttpResponse.json(locations) });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  const table = await screen.findByRole("table");
  const rows = within(table).getAllByRole("row");
  expect(rows).toHaveLength(3);

  const running = within(rows[1]);
  expect(running.getByRole("link", { name: /example\/app:1\.0$/ })).toHaveAttribute("href", expect.stringContaining("image%2Fsha256"));
  expect(running.getByText("aaaaaaaaaaaa")).toBeInTheDocument();
  expect(running.getByText("111122223333")).toBeInTheDocument();
  expect(running.getByText("running: 2 workloads")).toBeInTheDocument();
  expect(running.getByRole("link", { name: "app-1" })).toBeInTheDocument();
  expect(running.getByRole("link", { name: "example/app" })).toBeInTheDocument();

  const registry = within(rows[2]);
  expect(registry.getByText("registry only")).toBeInTheDocument();
  expect(registry.getByText("unknown")).toBeInTheDocument();
  expect(registry.getByText(/found in the 40 repositories it read \(9 not read\)/)).toBeInTheDocument();
  expect(running.getByRole("link", { name: "example/app" })).toHaveAttribute("title", "a file in the repository names this image, medium confidence");
});

test("a package's blast radius defaults to Reached by and is never Isolated while images ship it", async () => {
  const seen: string[] = [];
  packagePage({
    locations: () => HttpResponse.json(locations),
    blast: () => HttpResponse.json({
      seed_id: PKG, max_depth: 3, reachable: 1, truncated: false, sentinels: [],
      assets: [pkgAsset, { ...pkgAsset, id: runningImage.id, name: "app", type: "container_image" }],
      edges: [{ src_id: runningImage.id, dst_id: PKG, edge_type: "runs_package" }],
    }),
  });
  server.events.on("request:start", ({ request }) => {
    if (request.url.includes("blast-radius")) seen.push(new URL(request.url).searchParams.get("direction") ?? "");
  });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  // What reaches a package is its dependents, not a blast radius.
  expect(await screen.findByText("1 dependent")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: /^Dependents/ })).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: /^Blast radius/ })).not.toBeInTheDocument();
  expect(seen[0]).toBe("in");
  expect(seen).not.toContain("attack");
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

test("an empty walk on a package that images ship says so instead of Isolated", async () => {
  packagePage({ locations: () => HttpResponse.json(locations) });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  expect(await screen.findByText(/Installed in 2 images \(listed above\)/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

test("a failed locations read is unknown, never an empty table or Isolated", async () => {
  packagePage({ locations: () => HttpResponse.json({ detail: "where this asset is installed could not be read" }, { status: 503 }) });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  expect(await screen.findByText(/Unknown where this package is installed/)).toBeInTheDocument();
  expect(await screen.findByText(/^Unknown — what reaches this asset could not be read/)).toBeInTheDocument();
  expect(screen.getByText("unknown — could not be read")).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Installed in 0 images/)).not.toBeInTheDocument();
});

test("a package no image ships, with the incoming walk also empty, is Isolated", async () => {
  packagePage({
    locations: () => HttpResponse.json({ ...locations, image_count: 0, running_image_count: 0, accounts: [], images: [] }),
  });
  renderApp(`/investigate/assets/${encodeURIComponent(PKG)}`);

  expect(await screen.findByText("No container image ships this package")).toBeInTheDocument();
  expect(await screen.findByText(/Isolated — nothing can reach this asset/)).toBeInTheDocument();
});

test("a non-package asset with an empty outgoing walk is not Isolated when other assets reach it", async () => {
  const asset = { id: "i-9", name: "db", type: "ec2_instance", provider: "aws", region: "eu-west-1", graph_base_score: 1, risk_known: true, finding_count: 0, max_score: 0, last_seen: "2026-06-10T00:00:00Z", environment: "prod", environment_source: "tag:env" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-9", () => HttpResponse.json(asset)),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/assets/i-9/blast-radius", ({ request }) =>
      new URL(request.url).searchParams.get("direction") === "reached_by"
        ? HttpResponse.json({ seed_id: "i-9", max_depth: 3, reachable: 1, truncated: false, sentinels: [], assets: [asset, { ...asset, id: "i-8" }], edges: [{ src_id: "i-8", dst_id: "i-9", edge_type: "runs_in" }] })
        : HttpResponse.json({ seed_id: "i-9", max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] }),
    ),
  );
  renderApp("/investigate/assets/i-9");

  expect(await screen.findByText(/1 asset reaches this asset/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

test("a package finding shows where the package is installed, linking to the package page", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f9", () => HttpResponse.json({
      id: "f9", source: "osv", type: "vulnerability", severity: "critical", title: "CVE-2026-0001 in example-lib",
      resource_id: PKG, resource_type: "package", score: 95, score_band: "page", known_exploited: true,
      detected_at: "2026-06-14T00:00:00Z",
      exposure: { internet_facing: false, internet_reachable: false, peers_known: false, privesc_peer_finding: false },
      blast: { count: 0, known: false }, provenance: {}, factors: [], peers: [],
    })),
    http.get("/api/beliefs/f9", () => new HttpResponse(null, { status: 404 })),
    http.get(`${pkgPath}/blast-radius`, blastEmpty),
    http.get(`${pkgPath}/locations`, () => HttpResponse.json(locations)),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f9");

  const box = await screen.findByTestId("package-install-summary");
  expect(await within(box).findByText("Installed in 2 images across 2 accounts (1 running)")).toBeInTheDocument();
  expect(within(box).getByRole("link", { name: /example\/app:1\.0$/ })).toBeInTheDocument();
  expect(within(box).getByText("repo: example/app")).toBeInTheDocument();
  expect(within(box).getByText("repo: unknown")).toBeInTheDocument();
  expect(within(box).getByRole("link", { name: "Package page →" })).toHaveAttribute("href", expect.stringContaining("pkg%3Apypi"));
});

test("a package finding whose locations read failed says unknown", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f9", () => HttpResponse.json({
      id: "f9", source: "osv", type: "vulnerability", severity: "critical", title: "CVE-2026-0001 in example-lib",
      resource_id: PKG, score: 95, score_band: "page", known_exploited: true, detected_at: "2026-06-14T00:00:00Z",
      exposure: { internet_facing: false, internet_reachable: false, peers_known: false, privesc_peer_finding: false },
      blast: { count: 0, known: false }, provenance: {}, factors: [], peers: [],
    })),
    http.get("/api/beliefs/f9", () => new HttpResponse(null, { status: 404 })),
    http.get(`${pkgPath}/blast-radius`, blastEmpty),
    http.get(`${pkgPath}/locations`, () => HttpResponse.json({ detail: "boom" }, { status: 503 })),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f9");

  const box = await screen.findByTestId("package-install-summary");
  expect(await within(box).findByText(/Unknown where this package is installed/)).toBeInTheDocument();
});

test("a finding on a non-package resource has no install summary", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json({
      id: "f1", source: "cspm", type: "exposure", severity: "high", title: "Public bucket", resource_id: "bucket-1",
      resource_type: "s3_bucket", score: 80, score_band: "page", detected_at: "2026-06-14T00:00:00Z",
      exposure: { internet_facing: false, internet_reachable: false, peers_known: false, privesc_peer_finding: false },
      blast: { count: 0, known: false }, provenance: {}, factors: [], peers: [],
    })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/bucket-1/blast-radius", blastEmpty),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("Public bucket")).toBeInTheDocument();
  expect(screen.queryByTestId("package-install-summary")).not.toBeInTheDocument();
});

// The guard: incoming evidence of any kind forbids "Isolated".
test("emptyBlastNotice is Isolated only when no read found, or failed to find, an incoming edge", () => {
  const ready = (count: number) => ({ status: "ready" as const, count });
  const installs = (count: number, others = 0) => ({ status: "ready" as const, count, others });
  const failed = { status: "error" as const, count: 0 };
  for (const dir of ["attack", "in", "both"] as const) {
    expect(emptyBlastNotice(dir, ready(0)).kind).toBe("isolated");
    expect(emptyBlastNotice(dir, ready(3)).kind).toBe("incoming");
    expect(emptyBlastNotice(dir, ready(0), installs(5)).kind).toBe("incoming");
    expect(emptyBlastNotice(dir, failed).kind).toBe("unknown");
    expect(emptyBlastNotice(dir, ready(0), { ...failed, others: 0 }).kind).toBe("unknown");
    expect(emptyBlastNotice(dir, { status: "loading", count: 0 }).kind).toBe("pending");
    expect(emptyBlastNotice(dir, failed, installs(2)).kind).toBe("incoming");
  }
});

test("VMs that ship a package are counted apart from images and still forbid Isolated", () => {
  const n = emptyBlastNotice("attack", { status: "ready", count: 0 }, { status: "ready", count: 0, others: 3 });
  expect(n.kind).toBe("incoming");
  expect(n.message).toContain("3 other runners (not container images)");
  expect(n.message).not.toMatch(/Installed in \d+ image/);
});

test("a truncated read that found no image is not absence", () => {
  expect(installProbe({ isError: false, data: { ...locations, image_count: 0, images: [], accounts: [], truncated: true } }).status).toBe("error");
  expect(installProbe({ isError: false, data: { ...locations, image_count: 0, images: [], accounts: [] } }).status).toBe("ready");
});

test("installedSummary treats a truncated list as a lower bound in every count", () => {
  expect(installedSummary({ ...locations, truncated: true })).toBe(
    "Installed in at least 2 images across at least 2 accounts (at least 1 running)",
  );
  expect(installedSummary({ ...locations, running_truncated: true })).toBe("Installed in 2 images across 2 accounts (at least 1 running)");
  expect(installedSummary({ ...locations, image_count: 1, accounts: ["111122223333"], running_image_count: 0 })).toBe(
    "Installed in 1 image across 1 account (0 running)",
  );
});

// The live case: one image, no workload seen, but 17 runtimes have no
// workload inventory. That is "running: unknown", never "(0 running)".
test("installedSummary says running is unknown when runtimes lack workload inventory", () => {
  const gap = "17 container runtimes have no workload inventory (10 EKS clusters, 7 Lambda functions)";
  const unmeasured = { ...registryImage, running_known: false };
  expect(
    installedSummary({ ...locations, image_count: 1, accounts: ["444455556666"], running_image_count: 0, images: [unmeasured], running_gap: gap }),
  ).toBe(`Installed in 1 image across 1 account (running: unknown — ${gap})`);
  expect(installedSummary({ ...locations, images: [runningImage, unmeasured], running_gap: gap })).toBe(
    `Installed in 2 images across 2 accounts (at least 1 running — ${gap})`,
  );
});

test("an empty truncated list is unknown, never none", () => {
  const empty = { ...locations, image_count: 0, images: [], accounts: [], running_image_count: 0 };
  expect(installedSummary({ ...empty, truncated: true })).toMatch(/^Unknown/);
  expect(installedSummary(empty)).toBe("No container image ships this package");
});

test("other runners are labelled apart from images and bounded", () => {
  const empty = { ...locations, image_count: 0, images: [], accounts: [], running_image_count: 0 };
  expect(installedSummary({ ...empty, other_runner_count: 2 })).toBe(
    "Not installed in any container image; 2 other runners (not container images) ship it",
  );
  expect(installedSummary({ ...locations, other_runner_count: 1000, other_runners_at_least: true })).toContain(
    "also at least 1000 other runners (not container images)",
  );
  expect(installedSummary({ ...locations, other_runner_count: 4, other_runners_known: false })).not.toContain("other runner");
});

test("a registry image whose workload read was cut short is unknown, not registry only", () => {
  expect(runningLabel({ ...registryImage, in_registry: true, running_known: false })).toBe("running: unknown");
  expect(runningLabel(registryImage)).toBe("registry only");
  expect(runningLabel({ ...registryImage, in_registry: false })).toBe("no running workload seen");
});

test("an image with no repository is labelled by its digest, never blank", () => {
  expect(imageLabel({ ...registryImage, repository: "", tag: "" })).toBe("bbbbbbbbbbbb");
  expect(imageLabel(runningImage)).toContain("example/app:1.0");
});

test("under truncation the running label and the incoming notice are lower bounds", () => {
  expect(runningLabel(runningImage, true)).toBe("running: at least 2 workloads");
  expect(runningLabel(runningImage)).toBe("running: 2 workloads");
  const probe = installProbe({ isError: false, data: { ...locations, truncated: true } });
  expect(emptyBlastNotice("attack", { status: "ready", count: 0 }, probe).message).toContain("Installed in at least 2 images");
  const vms = installProbe({
    isError: false,
    data: { ...locations, image_count: 0, images: [], accounts: [], other_runner_count: 1000, other_runners_at_least: true },
  });
  expect(emptyBlastNotice("in", { status: "ready", count: 0 }, vms).message).toContain("at least 1000 other runners");
  const exact = installProbe({ isError: false, data: locations });
  expect(emptyBlastNotice("attack", { status: "ready", count: 0 }, exact).message).not.toContain("at least");
});

test("an asset page's walk is named for what it counts, never a package's blast radius", () => {
  expect(blastHeading("in", true, 24)).toEqual({ title: "Dependents", count: "24 dependents" });
  expect(blastHeading("in", false, 1)).toEqual({ title: "Reached by", count: "1 asset reaches it" });
  expect(blastHeading("attack", true, 0)).toEqual({ title: "Blast radius", count: "0 reachable" });
  expect(blastHeading("attack", false, 3)).toEqual({ title: "Blast radius", count: "3 reachable" });
  expect(blastHeading("both", false, 2)).toEqual({ title: "Connections", count: "2 connected" });
});

// An exposed Lambda read "Isolated — nothing can reach this asset": the
// internet reaching it is a sentinel, and a floor is never isolation.
test("Reached by names the internet, walks the attack backwards and never calls a floor isolated", () => {
  expect(blastHeading("in", false, 0, true)).toEqual({ title: "Reached by", count: "the internet reaches it" });
  expect(blastHeading("in", false, 2, true)).toEqual({ title: "Reached by", count: "the internet and 2 assets reach it" });
  expect(blastWalkDirection("in", false)).toBe("reached_by");
  expect(blastWalkDirection("in", true)).toBe("in");
  expect(blastWalkDirection("attack", false)).toBe("attack");
  expect(reachers({ assets: [{}, {}], sentinels: [{ type: "internet" }] })).toEqual({ assets: 1, internet: true });
  const floor = "identities whose policies grant access to it are not modelled";
  for (const dir of ["in", "attack"] as const) {
    const n = emptyBlastNotice(dir, { status: "ready", count: 0, floor });
    expect(n.kind).toBe("unknown");
    expect(n.message).toContain(floor);
    expect(n.message).not.toMatch(/Isolated/);
  }
});

test("a tag_commit link names the tag and how many repositories the search covered", () => {
  expect(provenanceLabel({ id: "r", name: "example/app", provenance: "tag_commit", confidence: "low", tag: "abc1234", searched_repos: "51" }))
    .toBe("the image tag abc1234 is a commit of the repository, the only commit it names among the 51 repositories searched");
  expect(provenanceLabel({ id: "r", name: "example/app", provenance: "image_ref" })).toBe("a file in the repository names this image");
  expect(provenanceLabel({ id: "r", name: "example/app", provenance: "build_push" })).toBe("a workflow in the repository pushes this image");
  expect(provenanceLabel({ id: "r", name: "example/app", provenance: "compose_build" })).toBe("a compose file in the repository builds this image");
  expect(provenanceLabel({ id: "r", name: "example/app", provenance: "tag_commit", tag: "abc1234", oci_source: "agrees" }))
    .toBe("the image tag abc1234 is a commit of the repository; the image's OCI source annotation names the same commit");
});
