import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { headerTypeLabel, typeMetaFor } from "../lib/assetMeta";

const asset = {
  id: "i-1",
  name: "web-server",
  type: "ec2_instance",
  provider: "aws",
  region: "eu-west-1",
  public_ip: "203.0.113.7",
  private_ip: "10.0.1.5",
  exposure_tier: "confirmed",
  graph_base_score: 72, risk_known: true, finding_count: 1, max_score: 80,
  last_seen: "2026-06-10T00:00:00Z",
  environment: "prod",
  environment_source: "tag:env",
};

test("renders an asset and its blast radius", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({
        seed_id: "i-1",
        max_depth: 2, reachable: 1,
        truncated: false,
        // The blast radius includes the seed (depth 0) plus reachable assets.
        assets: [asset, { ...asset, id: "i-2", name: "db", graph_base_score: 40, risk_known: true, finding_count: 0, max_score: 0 }],
        // A sentinel is drawn, never counted.
        sentinels: [{ id: "internet", type: "internet" }],
        edges: [{ src_id: "i-1", dst_id: "i-2", edge_type: "runs_in" }],
      }),
    ),
    http.get("/api/findings", () =>
      HttpResponse.json({
        items: [{ id: "f1", source: "cspm", type: "exposure", severity: "high", score: 80, score_band: "page", title: "Public bucket", check_id: "aws-s3-public", detected_at: "2026-06-10T00:00:00Z" }],
        next_cursor: "",
      }),
    ),
  );

  renderApp("/investigate/assets/i-1");

  // The asset name appears in the page heading (and again as a graph node).
  expect(await screen.findByRole("heading", { name: "web-server" })).toBeInTheDocument();
  // Network addressing surfaces; the exposure tier, not the address, marks
  // the asset internet-facing.
  expect(screen.getByText("203.0.113.7")).toBeInTheDocument();
  expect(screen.getByText("10.0.1.5")).toBeInTheDocument();
  expect(screen.getAllByText("Internet-exposed").length).toBeGreaterThan(0);
  expect(screen.queryByText(/internet-facing/i)).not.toBeInTheDocument();
  expect(screen.getByText("Production (tag:env)")).toBeInTheDocument();
  // The asset's findings are listed (its real risk), linkable to the finding detail.
  expect(await screen.findByText("Public bucket")).toBeInTheDocument();
  expect(screen.getByText("1 on this asset")).toBeInTheDocument();
  // The blast radius renders as a graph (1 reachable besides the seed), not the
  // "Isolated" empty state, and offers the can-reach / reached-by toggle.
  expect(await screen.findByText("1 reachable")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Reached by" })).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

// A host's own vm_vuln findings are its package findings placed on the host:
// the card says the two counts overlap, and names the real CVE gap (binary
// names against a source-keyed feed), not "no advisory feed".
test("a host's package findings say they overlap its own and name the CVE gap", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 1, truncated: false, sentinels: [], assets: [asset], edges: [] }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/assets/i-1/package-findings", () =>
      HttpResponse.json({
        asset_id: "i-1", asset_type: "ec2_instance", packages_count: 700, packages_truncated: false, inventory_known: true,
        cve_matchable: false, cve_gap: "no_source_package_names", count_at_least: true, lower_bound_reasons: ["cve_not_matchable"],
        total: 120, by_severity: { high: 120 }, known_exploited_count: 2, kev_known: true, top_suppressed_count: 0, suppressed_known: true, unscored_count: 0, max_score: 90, top: [],
      }),
    ),
  );

  const { unmount } = renderApp("/investigate/assets/i-1");

  const card = await screen.findByTestId("package-findings");
  expect(within(card).getByTestId("package-findings-overlap")).toHaveTextContent("overlap the host's own findings");
  expect(within(card).getByText(/binary package names only/)).toBeInTheDocument();
  expect(within(card).queryByText(/no advisory feed/)).not.toBeInTheDocument();
  unmount();
});

// The page states the server's blast radius, the attack walk MCP and the
// finding page count, not the length of the drawn list: a structural walk
// once read "Reaches 77+" beside a server count of 60.
test("the blast radius is the server's attack walk count, with its lower bound", async () => {
  const seen: string[] = [];
  server.events.on("request:start", ({ request }) => {
    if (request.url.includes("blast-radius")) seen.push(new URL(request.url).searchParams.get("direction") ?? "");
  });
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({
        seed_id: "i-1", max_depth: 2, truncated: false, reachable: 60,
        lower_bound: true, lower_bound_reason: "the role's data-plane grants have no edge",
        assets: [asset, { ...asset, id: "i-2", name: "db" }, { ...asset, id: "i-3", name: "cache" }],
        sentinels: [{ id: "internet", type: "internet" }],
        edges: [{ src_id: "i-1", dst_id: "i-2", edge_type: "has_role" }],
      }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp("/investigate/assets/i-1");

  expect(await screen.findByText("at least 60 reachable")).toBeInTheDocument();
  expect(screen.queryByText(/2 reachable/)).not.toBeInTheDocument();
  expect(seen[0]).toBe("attack");
  expect(seen).not.toContain("out");
});

test("an unread finding rollup counts the listed findings, not its own 0", async () => {
  const unread = { ...asset, risk_known: false, finding_count: 0, max_score: 0 };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(unread)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [unread], edges: [] }),
    ),
    http.get("/api/findings", () =>
      HttpResponse.json({
        items: [{ id: "f1", source: "cspm", type: "exposure", severity: "medium", score: 50, score_band: "monitor", title: "Open port", check_id: "aws-sg-open", detected_at: "2026-06-10T00:00:00Z" }],
        next_cursor: "",
      }),
    ),
  );
  renderApp("/investigate/assets/i-1");

  expect(await screen.findByText("Open port")).toBeInTheDocument();
  expect(screen.getByText("1 on this asset")).toBeInTheDocument();
  expect(screen.queryByText("0 on this asset")).not.toBeInTheDocument();
});

// A private-zone DNS record has a domain, which once badged it internet-facing.
// The badge is the exposure tier; no exposure rule evaluates a DNS record, and
// its private name is labelled as one.
test("a private DNS record is never badged internet-facing", async () => {
  const record = {
    ...asset, id: "Z1/A/db.internal.example", name: "db.internal.example", type: "dns_record",
    public_ip: undefined, private_ip: undefined, domain: "db.internal.example", exposure_tier: "unknown",
    metadata: { private: "true", public: "false", type: "A" },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id", () => HttpResponse.json(record)),
    http.get("/api/assets/:id/blast-radius", () =>
      HttpResponse.json({ seed_id: record.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [record], edges: [] }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp(`/investigate/assets/${encodeURIComponent(record.id)}`);

  expect(await screen.findByText("Domain (private zone)")).toBeInTheDocument();
  expect(screen.queryByText("internet-facing")).not.toBeInTheDocument();
});

// A world-open security group read exposure_tier "unknown", and its page
// showed nothing, exactly as a measured "none" did, while the Assets list sent
// the reader to the page to tell the two apart.
test("the header tells exposure unknown from not exposed", async () => {
  for (const [tier, label] of [["unknown", "Exposure unknown"], ["none", "Not internet-exposed"]] as const) {
    const sg = { ...asset, id: `sg-${tier}`, name: `sg-${tier}`, type: "security_group", exposure_tier: tier };
    server.use(
      meHandler("viewer"),
      http.get("/api/assets/:id", () => HttpResponse.json(sg)),
      http.get("/api/assets/:id/blast-radius", () =>
        HttpResponse.json({ seed_id: sg.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [sg], edges: [] }),
      ),
      http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    );
    const { unmount } = renderApp(`/investigate/assets/${sg.id}`);
    expect(await screen.findByText(label)).toBeInTheDocument();
    unmount();
  }
});

// exposure_tier grades only the asset's own entry point. An EKS node behind a
// load balancer the graph could not resolve read "Not internet-exposed" alone
// while its graph reach was not measured; the header now says so, in the
// sentence get_asset_context returns.
// An EKS node behind a public load balancer carries exposure_tier none (no
// entry edge of its own) and a reachable graph reach. The page read "Not
// internet-exposed" alone; it now states the reach and its hops, as
// get_asset_context does.
test("the header states a reachable graph reach beside exposure none", async () => {
  const summary = "reachable from the internet in 1 hop(s) through the graph";
  const node = { ...asset, id: "i-node", exposure_tier: "none", internet_reach: { state: "reachable", hops: 1, summary } };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id", () => HttpResponse.json(node)),
    http.get("/api/assets/:id/blast-radius", () =>
      HttpResponse.json({ seed_id: node.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [node], edges: [] }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp(`/investigate/assets/${node.id}`);
  expect(await screen.findByText("Internet-reachable in 1 hop through the graph")).toBeInTheDocument();
  expect(screen.getByText("No direct internet entry")).toBeInTheDocument();
  expect(screen.getByText(summary)).toBeInTheDocument();
  expect(screen.queryByText("Not internet-exposed")).not.toBeInTheDocument();
});

// A Lambda execution role's walk found nothing among the edges it models, and
// the page read "Blast radius at least 0 reachable" and "found nothing
// reachable from this identity". A zero floor reads unmeasured.
test("a zero blast radius that is a lower bound reads unmeasured on an identity", async () => {
  const role = { ...asset, id: "arn:aws:iam::000000000000:role/r", name: "r", type: "iam_role" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id", () => HttpResponse.json(role)),
    http.get("/api/assets/:id/blast-radius", () =>
      HttpResponse.json({ seed_id: role.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [role], edges: [],
        lower_bound: true, lower_bound_reason: "data-plane access an AWS identity policy grants is not modelled" }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp(`/investigate/assets/${encodeURIComponent(role.id)}`);
  expect(await screen.findByText("unmeasured: nothing modelled is reachable from it, but that is a lower bound")).toBeInTheDocument();
  expect(screen.queryByText(/at least 0/)).not.toBeInTheDocument();
  expect(screen.getByText(/its reach is unmeasured, not zero/)).toBeInTheDocument();
});

// The reached-by walk rendered "at least 0 assets reach it" from a floor of 0.
test("a zero floor on the reached-by walk reads unmeasured", async () => {
  const fn = { ...asset, id: "fn-2", name: "worker", type: "lambda_function" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/fn-2", () => HttpResponse.json(fn)),
    http.get("/api/assets/fn-2/blast-radius", () =>
      HttpResponse.json({ seed_id: "fn-2", max_depth: 2, reachable: 0, truncated: false, assets: [fn], sentinels: [], edges: [],
        lower_bound: true, lower_bound_reason: "identities whose policies grant access to it are not modelled" }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp("/investigate/assets/fn-2");
  fireEvent.click(await screen.findByRole("button", { name: "Reached by" }));
  expect(await screen.findByText("unmeasured: nothing modelled reaches it, but that is a lower bound")).toBeInTheDocument();
  expect(screen.queryByText(/at least 0/)).not.toBeInTheDocument();
});

test("the header states a reach the graph could not measure beside exposure none", async () => {
  const summary = "internet reach not measured: a reachable load balancer may forward to it through a target group whose targets were not read or did not resolve to an inventoried instance";
  for (const [reach, shown] of [
    [{ state: "not_measured", reason: "x", summary }, true],
    [{ state: "not_reachable", summary: "no internet path reaches it in the graph" }, false],
    [undefined, false],
  ] as const) {
    const node = { ...asset, id: "i-node", exposure_tier: "none", internet_reach: reach };
    server.use(
      meHandler("viewer"),
      http.get("/api/assets/:id", () => HttpResponse.json(node)),
      http.get("/api/assets/:id/blast-radius", () =>
        HttpResponse.json({ seed_id: node.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [node], edges: [] }),
      ),
      http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    );
    const { unmount } = renderApp(`/investigate/assets/${node.id}`);
    expect(await screen.findByText("Not internet-exposed")).toBeInTheDocument();
    if (shown) {
      expect(screen.getByText("Reach not measured")).toBeInTheDocument();
      expect(screen.getByText(summary)).toBeInTheDocument();
    } else {
      expect(screen.queryByText("Reach not measured")).not.toBeInTheDocument();
    }
    unmount();
  }
});

test("an image page hides the raw registry verdict, which may have expired, but keeps the push time", async () => {
  const image = {
    ...asset,
    id: "img-1",
    name: "web",
    type: "container_image",
    metadata: {
      image_ref: "web:1",
      in_registry: "true",
      in_registry_as_of: "2026-01-01T00:00:00Z",
      pushed_at: "2025-12-31T00:00:00Z",
    },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/img-1", () => HttpResponse.json(image)),
    http.get("/api/assets/img-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "img-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [image], edges: [] }),
    ),
  );
  renderApp("/investigate/assets/img-1");

  expect(await screen.findByText("Pushed at")).toBeInTheDocument();
  expect(screen.getByText("Image ref")).toBeInTheDocument();
  expect(screen.queryByText("In registry")).not.toBeInTheDocument();
  expect(screen.queryByText("In registry as of")).not.toBeInTheDocument();
});

// An image's risk with its packages is a floor when some packages were not
// judged: the page and the assistant say "at least", never an exact count.
test("an image's package risk floor reads at least, on the page and to the assistant", async () => {
  const image = {
    ...asset, id: "img-3", name: "api", type: "container_image",
    risk_known: true, risk_includes_packages: true, finding_count: 13, max_score: 52,
    risk_lower_bound: true, risk_lower_bound_reasons: ["coverage_gap"],
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/img-3", () => HttpResponse.json(image)),
    http.get("/api/assets/img-3/blast-radius", () =>
      HttpResponse.json({ seed_id: "img-3", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [image], edges: [] }),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  const messages: string[] = [];
  const onOpen = (e: Event) => messages.push((e as CustomEvent<{ message: string }>).detail.message);
  window.addEventListener("graph:chat-open", onOpen);
  renderApp("/investigate/assets/img-3");

  expect(await screen.findByText(/at least 13 with its packages, worst score at least 52/)).toBeInTheDocument();
  expect(screen.getByText(/a lower bound: some of its packages were not matched or inventoried/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Ask AI/ }));
  window.removeEventListener("graph:chat-open", onOpen);
  expect(messages[0]).toContain("risk score: at least 52 (a lower bound: some of its packages were not matched or inventoried)");
  expect(messages[0]).toContain("at least 13 findings with its packages");
});

test("context shows labelled facts and keeps bookkeeping behind the raw metadata disclosure", async () => {
  const role = {
    ...asset,
    id: "role-1",
    name: "worker",
    type: "iam_role",
    metadata: {
      prov_connector_id: "59d61eac-81f6-4261-88d0-1cee3ea80811",
      organization_membership: '{"account_id":"1"}',
      privilege_tier_source: "no_permission_data",
      mfa_required_to_assume: "false",
      ingress: '[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]',
    },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/role-1", () => HttpResponse.json(role)),
    http.get("/api/assets/role-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "role-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [role], edges: [] }),
    ),
    http.get("/api/assets/role-1/changes", () =>
      HttpResponse.json({
        changes: [{ field: "meta:package_type", old_value: "", new_value: "Image", changed_at: "2026-12-23T19:00:37Z", first_recorded: true }],
        complete: true,
      }),
    ),
  );
  renderApp("/investigate/assets/role-1");

  expect(await screen.findByText("Privilege tier evidence")).toBeInTheDocument();
  expect(screen.getByText("no permission data")).toBeInTheDocument();
  expect(screen.getByText("MFA required to assume")).toBeInTheDocument();
  // A firewall rule is a fact about the resource: shown, read as a rule.
  expect(screen.getByText("Ingress rules (1)")).toBeInTheDocument();
  expect(screen.getByText("tcp 22 from 0.0.0.0/0")).toBeInTheDocument();
  expect(screen.queryByText("Prov connector id")).not.toBeInTheDocument();
  expect(screen.queryByText("Organization membership")).not.toBeInTheDocument();
  const raw = screen.getByText("Raw metadata (2)").closest("details")!;
  expect(raw).not.toHaveAttribute("open");
  expect(within(raw).getByText("prov_connector_id")).toBeInTheDocument();
  expect(await screen.findByText("Package type")).toBeInTheDocument();
  expect(screen.queryByText("meta:package_type")).not.toBeInTheDocument();
  // A key no earlier sync recorded is first recorded, not a change from ∅.
  expect(screen.getByText("first recorded")).toBeInTheDocument();
  expect(screen.getByText("1 field first recorded")).toBeInTheDocument();
  expect(screen.queryByText("∅")).not.toBeInTheDocument();
  expect(screen.queryByText(/recent change/)).not.toBeInTheDocument();
});

// A failed change-history read says so; only a successful empty read hides
// the section, so "no changes" and "not read" never look the same.
test("a failed change-history read shows as not read, an empty one shows nothing", async () => {
  for (const [status, body] of [[500, { detail: "boom" }], [200, { changes: [] }]] as const) {
    server.use(
      meHandler("viewer"),
      http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
      http.get("/api/assets/i-1/blast-radius", () =>
        HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] }),
      ),
      http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
      http.get("/api/assets/i-1/changes", () => HttpResponse.json(body, { status })),
    );
    const { unmount } = renderApp("/investigate/assets/i-1");
    await screen.findAllByText("web-server");
    if (status === 500) {
      expect(await screen.findByText(/Change history not read/)).toBeInTheDocument();
    } else {
      await new Promise((r) => setTimeout(r, 50));
      expect(screen.queryByText("Change history")).not.toBeInTheDocument();
    }
    unmount();
  }
});

test("truncated history is visible even when filtered records leave no rows", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () => HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] })),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/assets/i-1/changes", () => HttpResponse.json({ changes: [], complete: true, truncated: true })),
  );
  renderApp("/investigate/assets/i-1");
  expect(await screen.findByText(/History is truncated/)).toBeInTheDocument();
});

// At 390 px a long unbroken name (an ECR image ref) must truncate inside the
// header rather than widen the page: the title's flex ancestors need min-w-0.
test("the header title can shrink below its content width", async () => {
  const image = { ...asset, id: "img-2", type: "container_image", name: "123456789012.dkr.ecr.eu-central-1.amazonaws.com/example-service" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/img-2", () => HttpResponse.json(image)),
    http.get("/api/assets/img-2/blast-radius", () =>
      HttpResponse.json({ seed_id: "img-2", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [image], edges: [] }),
    ),
  );
  renderApp("/investigate/assets/img-2");

  const h1 = await screen.findByRole("heading", { level: 1, name: image.name });
  expect(h1).toHaveClass("truncate");
  for (let el = h1.parentElement; el && !el.querySelector("button"); el = el.parentElement) {
    expect(el.className).toMatch(/\bmin-w-0\b/);
  }
});

function diskScanAsset(diskScan: Record<string, unknown>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] }),
    ),
    http.get("/api/assets/i-1/disk-scan", () => HttpResponse.json(diskScan)),
  );
}

test("disk scan panel: a scanned volume shows its source, time and package count", async () => {
  diskScanAsset({
    asset_id: "i-1", state: "scanned",
    volumes: [{ volume_ref: "vol-1", snapshot_source: "reused", encrypted: false, inventory_known: true, cve_matchable_known: true, package_count: 312, observed_at: "2026-06-10T00:00:00Z" }],
  });
  renderApp("/investigate/assets/i-1");

  const panel = await screen.findByRole("region", { name: "Disk scan" });
  expect(within(panel).getByText("Scanned")).toBeInTheDocument();
  expect(within(panel).getByText("vol-1")).toBeInTheDocument();
  expect(within(panel).getByText(/312 packages read from an existing snapshot/)).toBeInTheDocument();
  expect(within(panel).getByText(/observed/)).toBeInTheDocument();
});

test("disk scan panel: a demo volume says a bundled image was read, never a snapshot", async () => {
  diskScanAsset({
    asset_id: "i-1", state: "scanned",
    volumes: [{ volume_ref: "demo-image-debian12", snapshot_source: "bundled_image", encrypted: false, inventory_known: true, cve_matchable_known: true, package_count: 4, observed_at: "2026-06-10T00:00:00Z" }],
  });
  renderApp("/investigate/assets/i-1");

  const panel = await screen.findByRole("region", { name: "Disk scan" });
  expect(within(panel).getByText(/4 packages read from a bundled demo disk image/)).toBeInTheDocument();
  expect(within(panel).queryByText(/snapshot/)).not.toBeInTheDocument();
});

test("disk scan panel: not enabled reads as unknown, never as clean", async () => {
  diskScanAsset({ asset_id: "i-1", state: "not_enabled", gap: "not_enabled", volumes: [] });
  renderApp("/investigate/assets/i-1");

  const panel = await screen.findByRole("region", { name: "Disk scan" });
  expect(within(panel).getByText("Not enabled")).toBeInTheDocument();
  expect(within(panel).getByText(/not a clean result/)).toBeInTheDocument();
  expect(within(panel).queryByText(/no vulnerabilities/i)).not.toBeInTheDocument();
});

test("disk scan panel: a gap is explained in plain English with the volume marked not read", async () => {
  diskScanAsset({
    asset_id: "i-1", state: "none", gap: "encrypted_no_key",
    volumes: [{ volume_ref: "vol-2", encrypted: true, inventory_known: false, cve_matchable_known: false, gap: "encrypted_no_key", package_count: 0, observed_at: "2026-06-10T00:00:00Z" }],
  });
  renderApp("/investigate/assets/i-1");

  const panel = await screen.findByRole("region", { name: "Disk scan" });
  expect(within(panel).getByText("Not scanned")).toBeInTheDocument();
  expect(within(panel).getAllByText(/encrypted and no key is available to read it/).length).toBeGreaterThan(0);
  expect(within(panel).getByText(/Not read\./)).toBeInTheDocument();
  expect(within(panel).queryByText(/0 packages/)).not.toBeInTheDocument();
});

function runtimeAsset(type: string) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/k-1", () => HttpResponse.json({ ...asset, id: "k-1", name: "web", type, provider: "kubernetes", region: "prod" })),
    http.get("/api/assets/k-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "k-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.get("/api/assets/k-1/runtime-events", () =>
      HttpResponse.json({ asset_id: "k-1", window_days: 7, events: [] }),
    ),
  );
}

test("runtime events panel shows on a Kubernetes workload", async () => {
  runtimeAsset("k8s_deployment");
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText("Runtime events")).toBeInTheDocument();
  expect(await screen.findByText(/No runtime events in the last 7 days/)).toBeInTheDocument();
});

test("runtime events panel does not show on an asset that cannot receive events", async () => {
  runtimeAsset("s3_bucket");
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByRole("heading", { name: "web" })).toBeInTheDocument();
  expect(screen.queryByText("Runtime events")).not.toBeInTheDocument();
});

test("the header spells out a Kubernetes workload type", async () => {
  runtimeAsset("k8s_deployment");
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByRole("heading", { name: "web" })).toBeInTheDocument();
  expect(screen.getByText("Deployment")).toBeInTheDocument();
  expect(screen.queryByText("Deploy")).not.toBeInTheDocument();
});

test("the header names every Kubernetes type in full and other types by their shared label", () => {
  expect(headerTypeLabel("k8s_statefulset")).toBe("StatefulSet");
  expect(headerTypeLabel("k8s_daemonset")).toBe("DaemonSet");
  expect(headerTypeLabel("k8s_job")).toBe("Job");
  expect(headerTypeLabel("k8s_cronjob")).toBe("CronJob");
  expect(headerTypeLabel("k8s_pod")).toBe("Pod");
  expect(headerTypeLabel("k8s_cluster")).toBe("Cluster");
  expect(headerTypeLabel("k8s_namespace")).toBe("Namespace");
  expect(headerTypeLabel("k8s_service_account")).toBe("Service account");
  expect(headerTypeLabel("s3_bucket")).toBe(typeMetaFor("s3_bucket").label);
  expect(headerTypeLabel("something_new")).toBe("Something new");
});

const workload = { ...asset, id: "k-1", name: "web", type: "k8s_deployment", provider: "kubernetes", region: "prod" };
const pod = { ...workload, id: "k-1-pod", name: "web-abc", type: "k8s_pod" };

function workloadBlast(blast: () => Response | Promise<Response>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/k-1", () => HttpResponse.json(workload)),
    http.get("/api/assets/k-1/blast-radius", blast),
    http.get("/api/assets/k-1/runtime-events", () => HttpResponse.json({ asset_id: "k-1", window_days: 7, events: [] })),
  );
}

test("a workload's blast radius says it was taken through its pods", async () => {
  workloadBlast(() =>
    HttpResponse.json({
      seed_id: "k-1",
      max_depth: 4, reachable: 2,
      truncated: false,
      via_pods: 2,
      assets: [workload, pod, { ...asset, id: "role-1", name: "reader", type: "k8s_cluster_role" }],
      sentinels: [],
      edges: [
        { src_id: "k-1", dst_id: "k-1-pod", edge_type: "has_pod" },
        { src_id: "k-1-pod", dst_id: "role-1", edge_type: "can_access" },
      ],
    }),
  );
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/^Through its 2 pods/)).toBeInTheDocument();
  expect(screen.getByText("2 reachable")).toBeInTheDocument();
});

test("a workload with more pods than are walked says its reach is a lower bound", async () => {
  workloadBlast(() =>
    HttpResponse.json({ seed_id: "k-1", max_depth: 4, reachable: 1, truncated: true, via_pods: 5, sentinels: [], assets: [workload, pod], edges: [] }),
  );
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/more pods than are walked.*lower bound/)).toBeInTheDocument();
  expect(screen.queryByText(/showing the first reachable assets/)).not.toBeInTheDocument();
});

test("a workload with no pods in the inventory says there is nothing to walk, not that it is isolated", async () => {
  workloadBlast(() =>
    HttpResponse.json({ seed_id: "k-1", max_depth: 4, reachable: 0, truncated: false, via_pods: 0, sentinels: [], assets: [workload], edges: [] }),
  );
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/no pods in the inventory, so there is nothing to walk/)).toBeInTheDocument();
});

test("a workload whose pods could not be read shows the failure, not an empty blast radius", async () => {
  workloadBlast(() =>
    HttpResponse.json(
      { detail: "this workload's reach could not be measured: its pods could not be read" },
      { status: 503 },
    ),
  );
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/reach could not be measured/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Through its/)).not.toBeInTheDocument();
});

test("an asset without via_pods has no pods line", async () => {
  workloadBlast(() => HttpResponse.json({ seed_id: "k-1", max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [workload], edges: [] }));
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/Isolated/)).toBeInTheDocument();
  expect(screen.queryByText(/Through its/)).not.toBeInTheDocument();
});

test("a successful empty reach is isolated whatever the graph engine's state (the walk does not use it)", async () => {
  workloadBlast(() => HttpResponse.json({ seed_id: "k-1", max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [workload], edges: [] }));
  server.use(http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_configured" })));
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/Isolated/)).toBeInTheDocument();
  expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
});

test("a failed reach query is not shown as isolation", async () => {
  workloadBlast(() => HttpResponse.json({ detail: "walk failed" }, { status: 503 }));
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/Reachability not measured: .*walk failed/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
  expect(screen.queryByText("0 reachable")).not.toBeInTheDocument();
});

test("a reach no current correlation sweep stands behind says why, never isolated", async () => {
  const detail =
    "blast radius is unmeasured: no full correlation sweep has completed within the edge freshness window, so the edges a walk follows have aged out";
  workloadBlast(() => HttpResponse.json({ detail }, { status: 503 }));
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/Reachability not measured: .*no full correlation sweep has completed/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
  expect(screen.queryByText("0 reachable")).not.toBeInTheDocument();
});

test("a failed findings fetch says findings are unavailable, not that there are none", async () => {
  workloadBlast(() => HttpResponse.json({ seed_id: "k-1", max_depth: 3, reachable: 0, truncated: false, sentinels: [], assets: [workload], edges: [] }));
  server.use(http.get("/api/findings", () => HttpResponse.json({ detail: "boom" }, { status: 500 })));
  renderApp("/investigate/assets/k-1");

  expect(await screen.findByText(/Findings unavailable/)).toBeInTheDocument();
  expect(screen.queryByText("No findings on this asset.")).not.toBeInTheDocument();
});

// The Assets list and the asset page read one exposure field and name it
// with one function: an asset with a possible claim reads "Possibly
// internet-exposed" in both places, never "INTERNET?" on its row and
// "internet-facing" on its page (the demo's acme-web-1 did).
test("the list row and the asset page name the same exposure the same way", async () => {
  const possible = { ...asset, exposure_tier: "possible" };
  const row = { ...possible, kind: "resource", owner_known: false, why_known: true, exposure_known: true };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(possible)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, assets: [possible], sentinels: [], edges: [] })),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/assets/facets", () => HttpResponse.json({
      total: 1, kinds: [], by_provider: {}, by_type: {}, by_region: {}, accounts: [],
      tag_keys: { known: true, truncated: false, items: [] }, owners: { known: true, truncated: false, items: [] }, unknown_counts: [],
    })),
    http.get("/api/assets", () => HttpResponse.json({ items: [row], sort: "last_seen" })),
  );

  const page = renderApp("/investigate/assets/i-1");
  await screen.findByRole("heading", { name: "web-server" });
  const pageLabels = screen.getAllByText("Possibly internet-exposed");
  expect(pageLabels.length).toBeGreaterThan(0);
  expect(screen.queryByText(/internet-facing/i)).not.toBeInTheDocument();
  page.unmount();

  renderApp("/investigate/assets");
  const listRow = (await screen.findByText("web-server")).closest("tr")!;
  expect(within(listRow).getByText("Possibly internet-exposed")).toBeInTheDocument();
  expect(within(listRow).getByText("Possibly internet-exposed").title).toBe(pageLabels[0]!.closest("[title]")?.getAttribute("title"));
  expect(listRow.textContent).not.toMatch(/internet\?/i);
});

test("an AWS role states its admin signal, and unknown is never no", async () => {
  for (const [signal, want] of [
    [{ admin_known: true, is_admin: true }, "yes — unrestricted (every action, every resource)"],
    [{ admin_known: true, is_admin: true, admin_denies: "organizations:LeaveOrganization" }, "yes — every action, every resource, except organizations:LeaveOrganization"],
    [{ admin_known: true, is_admin: false }, "no"],
    [{ admin_known: false }, "unknown — policies, boundary or SCPs not fully read"],
    [{ admin_known: false, admin_unless_scp: true, admin_grant: true }, "unconfirmed — its policies grant admin, but the organization's SCPs were not read"],
    [{ admin_known: false, admin_grant: true }, "unconfirmed — its policies hold an admin-wide grant a Condition, boundary or Deny may narrow"],
  ] as const) {
    const role = { ...asset, id: "role-a", name: "deployer", type: "iam_role", ...signal };
    server.use(
      meHandler("viewer"),
      http.get("/api/assets/role-a", () => HttpResponse.json(role)),
      http.get("/api/assets/role-a/blast-radius", () =>
        HttpResponse.json({ seed_id: "role-a", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [role], edges: [] }),
      ),
    );
    const { unmount } = renderApp("/investigate/assets/role-a");
    const row = (await screen.findByText("Administrator")).closest("div")!;
    expect(within(row).getByText(want)).toBeInTheDocument();
    unmount();
  }
});

test("an asset the admin signal does not apply to shows no administrator row", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] }),
    ),
  );
  renderApp("/investigate/assets/i-1");
  expect(await screen.findByRole("heading", { name: "web-server" })).toBeInTheDocument();
  expect(screen.queryByText("Administrator")).not.toBeInTheDocument();
});

// "Reached by" on an internet-exposed Lambda read "Isolated — nothing can
// reach this asset". The page asks for the attack walk backwards, which
// returns the internet as a sentinel, and draws it.
test("Reached by an exposed function asks for reached_by and names the internet", async () => {
  const fn = { ...asset, id: "fn-1", name: "approval-webhook", type: "lambda_function" };
  const directions: (string | null)[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/fn-1", () => HttpResponse.json(fn)),
    http.get("/api/assets/fn-1/blast-radius", ({ request }) => {
      const dir = new URL(request.url).searchParams.get("direction");
      directions.push(dir);
      return HttpResponse.json(dir === "reached_by"
        ? { seed_id: "fn-1", max_depth: 2, reachable: 0, truncated: false, assets: [fn], sentinels: [{ id: "internet", type: "internet" }],
            edges: [{ src_id: "fn-1", dst_id: "internet", edge_type: "exposed_to_internet" }],
            lower_bound: true, lower_bound_reason: "identities whose policies grant access to it are not modelled" }
        : { seed_id: "fn-1", max_depth: 2, reachable: 0, truncated: false, assets: [fn], sentinels: [], edges: [] });
    }),
  );
  renderApp("/investigate/assets/fn-1");
  fireEvent.click(await screen.findByRole("button", { name: "Reached by" }));
  expect(await screen.findByText("at least the internet reaches it")).toBeInTheDocument();
  expect(directions).toContain("reached_by");
  expect(directions).not.toContain("in");
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

// The blast panel's Exposed, Exploitable, KEV and Toxic filters never matched
// (its nodes carried no signal) and no attack path appeared. Its nodes now say
// which the internet reaches, and the signals the walk cannot carry are not
// offered as filters that would read as clean.
test("the blast panel marks exposed nodes and offers no filter it cannot answer", async () => {
  const fn = { ...asset, id: "fn-2", name: "webhook", type: "lambda_function", exposure_tier: "confirmed" };
  const role = { ...asset, id: "role-2", name: "webhook-admin-role", type: "iam_role", exposure_tier: undefined };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/fn-2", () => HttpResponse.json(fn)),
    http.get("/api/assets/fn-2/blast-radius", () => HttpResponse.json({
      seed_id: "fn-2", max_depth: 2, reachable: 1, truncated: false, assets: [fn, role], sentinels: [{ id: "internet", type: "internet" }],
      edges: [{ src_id: "fn-2", dst_id: "internet", edge_type: "exposed_to_internet" }, { src_id: "fn-2", dst_id: "role-2", edge_type: "executes_as" }],
    })),
  );
  renderApp("/investigate/assets/fn-2");
  expect(await screen.findByText("1 reachable")).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Exposed" })).toBeInTheDocument();
  for (const name of ["KEV", "Exploitable", "Toxic"]) {
    expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
  }
  fireEvent.click(screen.getByRole("button", { name: "Exposed" }));
  expect(screen.queryByText("No nodes match the filter.")).not.toBeInTheDocument();
  expect(screen.getByText(/Attack paths/)).toBeInTheDocument();
});

// A walk cut at its budget read "500 reachable" beside "Results truncated":
// a cut walk is a floor, so its heading says "at least".
test("a truncated walk's heading is a floor", async () => {
  const reached = Array.from({ length: 3 }, (_, i) => ({ ...asset, id: `n${i}`, name: `n${i}` }));
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({
        seed_id: "i-1", max_depth: 2, reachable: 3, truncated: true, lower_bound: false, sentinels: [],
        assets: [asset, ...reached],
        edges: reached.map((r) => ({ src_id: "i-1", dst_id: r.id, edge_type: "x" })),
      }),
    ),
  );
  renderApp("/investigate/assets/i-1");
  expect(await screen.findByText("at least 3 reachable")).toBeInTheDocument();
  expect(screen.getByText(/Results truncated/)).toBeInTheDocument();
});

// The asset page never showed the owner GET /api/assets/{id} resolves, so a
// tagged EC2 instance's team, or a repo's CODEOWNERS team, could not be seen.
test("the details card shows the resolved owner, its source, and unknown when unresolved", async () => {
  for (const [owner, want] of [
    [{ team: "example-team", source: "codeowners", confidence: "high" }, "example-team (from CODEOWNERS, high confidence)"],
    [{ team: "payments", source: "tag" }, "payments (from tag)"],
    [{ team: "", source: "none" }, "unowned — no owner tag, CODEOWNERS rule or declaring repo"],
    [undefined, "unknown — could not be resolved"],
  ] as const) {
    const a = { ...asset, id: "own-a", ...(owner ? { owner } : {}) };
    server.use(
      meHandler("viewer"),
      http.get("/api/assets/own-a", () => HttpResponse.json(a)),
      http.get("/api/assets/own-a/blast-radius", () =>
        HttpResponse.json({ seed_id: "own-a", max_depth: 2, truncated: false, sentinels: [], assets: [a], edges: [] }),
      ),
    );
    const { unmount } = renderApp("/investigate/assets/own-a");
    const row = (await screen.findByText("Owner")).closest("div")!;
    expect(within(row).getByText(want)).toBeInTheDocument();
    unmount();
  }
});

// Opening an s3_bucket (or other blast sink / unwalkable type) must not fire
// a doomed direction=attack request (which returns HTTP 422). It defaults to
// Reached by (direction=reached_by), disables Can reach with the unwalked
// reason, and avoids triggering any 422 error.
test("an s3_bucket defaults to Reached by and never requests direction=attack on load", async () => {
  const bucket = {
    ...asset,
    id: "arn:aws:s3:::example-bucket",
    name: "example-bucket",
    type: "s3_bucket",
    provider: "aws",
    region: "eu-west-1",
    account_id: "111111111111",
    exposure_tier: "none",
  };
  const seenDirections: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id", () => HttpResponse.json(bucket)),
    http.get("/api/assets/:id/blast-radius", ({ request }) => {
      const dir = new URL(request.url).searchParams.get("direction") ?? "";
      seenDirections.push(dir);
      if (dir === "attack") {
        return HttpResponse.json(
          { detail: "blast radius is unmeasured: what a bucket's contents unlock is not recorded, so its reach cannot be measured" },
          { status: 422 },
        );
      }
      return HttpResponse.json({
        seed_id: bucket.id,
        max_depth: 2,
        reachable: 1,
        truncated: false,
        lower_bound: true,
        lower_bound_reason: "data-plane access granted by AWS identity policies is not modelled in full",
        sentinels: [],
        assets: [bucket, { ...asset, id: "arn:aws:iam::111111111111:role/example-role", name: "example-role", type: "iam_role" }],
        edges: [{ src_id: "arn:aws:iam::111111111111:role/example-role", dst_id: bucket.id, edge_type: "accesses" }],
      });
    }),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );

  renderApp(`/investigate/assets/${encodeURIComponent(bucket.id)}`);

  expect(await screen.findByRole("heading", { name: "example-bucket" })).toBeInTheDocument();
  // Defaults to "Reached by" because an S3 bucket has no outgoing attack walk of its own
  expect(await screen.findByRole("heading", { name: /^Reached by/ })).toBeInTheDocument();
  expect(screen.getByText(/at least 1 asset reaches it/)).toBeInTheDocument();

  // "Can reach" button is disabled and explains why
  const canReach = screen.getByRole("button", { name: "Can reach" });
  expect(canReach).toBeDisabled();
  expect(canReach).toHaveAttribute("title", expect.stringContaining("what a bucket's contents unlock is not recorded"));

  // Wait for the blast request to land, then verify direction=attack was never requested
  await waitFor(() => expect(seenDirections).toContain("reached_by"));
  expect(seenDirections).not.toContain("attack");
  expect(screen.queryByText(/Reachability not measured/)).not.toBeInTheDocument();
});

test("a dynamodb_table defaults to Reached by and never requests direction=attack on load", async () => {
  const table = {
    ...asset,
    id: "table-1",
    name: "users-table",
    type: "dynamodb_table",
    provider: "aws",
    region: "eu-west-1",
    exposure_tier: "none",
  };
  const seenDirections: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id", () => HttpResponse.json(table)),
    http.get("/api/assets/:id/blast-radius", ({ request }) => {
      const dir = new URL(request.url).searchParams.get("direction") ?? "";
      seenDirections.push(dir);
      if (dir === "attack") {
        return HttpResponse.json(
          { detail: "blast radius is unmeasured: what a table's contents unlock is not recorded, so its reach cannot be measured" },
          { status: 422 },
        );
      }
      return HttpResponse.json({
        seed_id: table.id,
        max_depth: 2,
        reachable: 0,
        truncated: false,
        sentinels: [],
        assets: [table],
        edges: [],
      });
    }),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );

  renderApp(`/investigate/assets/${encodeURIComponent(table.id)}`);

  expect(await screen.findByRole("heading", { name: "users-table" })).toBeInTheDocument();
  expect(await screen.findByRole("heading", { name: /^Reached by/ })).toBeInTheDocument();

  // "Can reach" button is disabled and explains why
  const canReach = screen.getByRole("button", { name: "Can reach" });
  expect(canReach).toBeDisabled();
  expect(canReach).toHaveAttribute("title", expect.stringContaining("what a table's contents unlock is not recorded"));

  // Wait for the blast request to land, then verify direction=attack was never requested
  await waitFor(() => expect(seenDirections).toContain("reached_by"));
  expect(seenDirections).not.toContain("attack");
  expect(screen.queryByText(/Reachability not measured/)).not.toBeInTheDocument();
});

test("a walkable iam_role returning 422 renders amber unmeasured note rather than a red error banner", async () => {
  const role = {
    ...asset,
    id: "role-sentinel",
    name: "worker-role",
    type: "iam_role",
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/role-sentinel", () => HttpResponse.json(role)),
    http.get("/api/assets/role-sentinel/blast-radius", () =>
      HttpResponse.json(
        { detail: "its only modelled attack paths reach secret:* (BlastOnlySentinels)" },
        { status: 422 },
      ),
    ),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );

  renderApp("/investigate/assets/role-sentinel");

  expect(await screen.findByRole("heading", { name: "worker-role" })).toBeInTheDocument();
  const unmeasured = await screen.findByText("its only modelled attack paths reach secret:* (BlastOnlySentinels)");
  expect(unmeasured).toBeInTheDocument();
  expect(unmeasured).toHaveClass("text-amber");
  expect(screen.queryByText(/Reachability not measured/)).not.toBeInTheDocument();
});


