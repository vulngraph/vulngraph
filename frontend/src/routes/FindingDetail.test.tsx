import { http, HttpResponse } from "msw";
import { act, fireEvent, screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const context = {
  id: "f1",
  source: "aws_guardduty",
  type: "threat",
  severity: "high",
  title: "SSH brute force against i-123",
  description: "An EC2 instance is being brute-forced over SSH.",
  resource_id: "i-123",
  check_id: "UnauthorizedAccess:EC2/SSHBruteForce",
  score: 82,
  score_band: "page",
  known_exploited: false,
  detected_at: "2026-06-14T00:00:00Z",
  exposure: { internet_facing: false, internet_reachable: true, peers_known: false, privesc_peer_finding: false },
  blast: { count: 4, by_type: { ec2_instance: 3 }, can_assume: [], truncated: false },
  provenance: { connector: "aws", owner: "payments-team", environment: "prod", age_bucket: "established" },
  reasoning: {
    action_class: "isolate",
    summary: "contain the host",
    rationale: "owned prod, internet-facing",
    outcome: "escalated",
    confidence_band: "low",
    confidence_score: 0.41,
    effective_n: 2.5,
    sample_count: 3,
    blast_radius: 4,
    cove_concerns: ["isolate would sever prod traffic"],
    decided_at: "2026-06-14T01:00:00Z",
  },
  factors: [{ source: "kev", points: 30, detail: "CISA KEV" }],
  peers: [{ type: "exposure", check_id: "aws-ec2-public-ip", severity: "high", score: 62, score_known: true, score_band: "pipeline" }],
};

const belief = {
  finding_id: "f1",
  resource_id: "i-123",
  claim: "Raw score 82 is not justified: the host is contained behind SSO+MFA and unreachable.",
  severity: "low",
  confidence: "high",
  status: "confirmed",
  provenance: "adjudicator",
  evidence: [
    { clause: "reachable only via SSO", source: "trust_entry", fact: "contained" },
    { clause: "no internet path", source: "reachability", fact: "unreachable" },
  ],
};

test("renders a finding's full context", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => HttpResponse.json(belief)),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({ nodes: [], edges: [], truncated: false }),
    ),
  );

  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("SSH brute force against i-123")).toBeInTheDocument();
  expect(screen.getByText("modeled internet path")).toBeInTheDocument();
  expect(screen.getByText("peer evidence incomplete")).toBeInTheDocument();
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
  // reasoning, factors, provenance, peers, blast all surface
  expect(screen.getByText("contain the host")).toBeInTheDocument();
  expect(screen.getByText("payments-team")).toBeInTheDocument();
  expect(screen.getByText(/CISA KEV/)).toBeInTheDocument();
  expect(screen.getByText("4 reachable")).toBeInTheDocument();
  expect(screen.getByText("aws-ec2-public-ip")).toBeInTheDocument();
  // a peer's band chip names the score band: not the wire value, and not a
  // bare word that reads as the detection severity. The peer's own severity
  // shows beside it, as its page shows it.
  const peerRow = screen.getByText("aws-ec2-public-ip").parentElement!;
  expect(within(peerRow).getByText("score 62 · medium band")).toBeInTheDocument();
  expect(within(peerRow).getByText("high")).toBeInTheDocument();
  // the 7-step AHC trace renders confidence evidence + the CoVe concern
  expect(screen.getByText(/41% decayed success rate/)).toBeInTheDocument();
  expect(screen.getByText(/isolate would sever prod traffic/)).toBeInTheDocument();
  // the true-severity belief panel: verdict, adjudicated provenance, cited evidence
  expect(await screen.findByText("True severity")).toBeInTheDocument();
  expect(screen.getByText("AI review")).toBeInTheDocument();
  expect(screen.getByText(/is not justified/)).toBeInTheDocument();
  expect(screen.getByText("Trusted entry point:")).toBeInTheDocument();
  expect(screen.getByText("contained")).toBeInTheDocument();
});

test("identifiers read as labels: source, connector, reachable types and score factors", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () =>
      HttpResponse.json({
        ...context,
        blast: { count: 3, by_type: { iam_policy: 2, secretsmanager_secret: 1 }, can_assume: [], truncated: false },
        factors: [
          { source: "epss", points: 15, detail: "EPSS 100%" },
          { source: "kev", points: 30, floor: 81, detail: "known exploited" },
          { source: "cross_cluster", points: 2, detail: "systemic" },
        ],
      }),
    ),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );

  renderApp("/investigate/findings/f1");

  expect(await screen.findByText(/^GuardDuty · /)).toBeInTheDocument();
  expect(screen.getByText("Connector")).toBeInTheDocument();
  expect(screen.getByText("AWS")).toBeInTheDocument();
  expect(screen.getByText("IAM policy")).toBeInTheDocument();
  expect(screen.getByText("Secrets Manager secret")).toBeInTheDocument();
  expect(screen.getByText("EPSS")).toBeInTheDocument();
  expect(screen.getByText("KEV")).toBeInTheDocument();
  expect(screen.getByText("Cross-cluster")).toBeInTheDocument();
  expect(screen.getByText("floor 81")).toBeInTheDocument();
});

// At 390 px four header actions do not fit beside the title: they must wrap
// under it rather than widen the page.
test("the header actions wrap instead of widening the page", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );

  renderApp("/investigate/findings/f1");

  const h1 = await screen.findByRole("heading", { level: 1, name: context.title });
  expect(h1).toHaveClass("min-w-0");
  const header = h1.parentElement!;
  expect(header).toHaveClass("flex-wrap");
  const actions = screen.getByRole("button", { name: "Ask AI →" }).parentElement!;
  expect(actions).toHaveClass("flex-wrap");
  expect(actions).not.toHaveClass("shrink-0");
  expect(within(actions).getByRole("button", { name: "Continue with my agent" })).toBeInTheDocument();
  expect(await screen.findByText("Teach Vulngraph")).toBeInTheDocument();
});

test("navigating between findings resets agent and teach-card state", async () => {
  const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
  let body: Record<string, unknown> | undefined;
  server.use(
    meHandler("admin"),
    http.get("/api/findings/:id", ({ params }) => HttpResponse.json({ ...context, id: params.id, title: `Finding ${params.id}`, resource_id: `resource-${params.id}`, environment: "unknown", code_links_known: true, provenance: { account_id: `account-${params.id}` } })),
    http.post("/api/notes", async ({ request }) => { body = await request.json() as Record<string, unknown>; return HttpResponse.json({ id: "note-1" }); }),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  try {
    const { router } = renderApp("/investigate/findings/f1");
    fireEvent.change(await screen.findByLabelText("Repository"), { target: { value: "example/first" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue with my agent" }));
    expect(await screen.findByRole("textbox", { name: "Agent prompt" })).toBeInTheDocument();
    await act(async () => { await router.navigate({ to: "/investigate/findings/$id", params: { id: "f2" } }); });
    expect(await screen.findByRole("heading", { name: "Finding f2" })).toBeInTheDocument();
    const repo = await screen.findByLabelText("Repository");
    expect(repo).toHaveValue("");
    expect(screen.queryByRole("textbox", { name: "Agent prompt" })).not.toBeInTheDocument();
    fireEvent.change(repo, { target: { value: "example/second" } });
    fireEvent.click(screen.getAllByLabelText("Apply to whole account")[1]);
    fireEvent.click(screen.getByRole("button", { name: "Save repo" }));
    await screen.findByText(/Saved — code-fix plans/);
    expect(body).toMatchObject({ subject_kind: "account", subject_id: "account-f2", value: { repo: "example/second" } });
  } finally {
    if (original) Object.defineProperty(navigator, "clipboard", original);
    else delete (navigator as { clipboard?: Clipboard }).clipboard;
  }
});

test("belief panel is absent when a finding has no belief (404)", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({ nodes: [], edges: [], truncated: false }),
    ),
  );

  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("SSH brute force against i-123")).toBeInTheDocument();
  expect(screen.queryByText("True severity")).not.toBeInTheDocument();
});

test("shows the pull request an agent opened for the finding", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => HttpResponse.json(belief)),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
    http.get("/api/findings/f1/code-fix", () =>
      HttpResponse.json({
        links: [
          {
            id: "l1", repo: "acme-corp/infra", path: "main.tf", pr_number: 7, pr_url: "https://github.com/acme-corp/infra/pull/7",
            gate: "pr_review", linked_by: "ops", linked_at: "2026-12-14T00:00:00Z", state: "merged",
            merged_at: "2026-12-14T10:00:00Z", outcome: "fixed", outcome_at: "2026-12-14T12:00:00Z", flagged: false,
            outside_files: 0, outside_files_incomplete: false, last_polled_at: null,
          },
        ],
      }),
    ),
  );

  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("Resolved after PR #7 merged")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "acme-corp/infra #7" })).toBeInTheDocument();
});

function withBlast(blast: Record<string, unknown>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json({ ...context, blast })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
}

test.each([
  ["known omitted", { count: 0 }],
  ["known false", { count: 0, known: false }],
])("zero blast with %s reads as unmeasured, never isolated", async (_n, blast) => {
  withBlast(blast);
  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("Blast radius unmeasured")).toBeInTheDocument();
  expect(screen.queryByText(/Isolated/)).not.toBeInTheDocument();
});

// The live case: a KEV package finding whose blast walk returned zero while it
// has a dependent and ships in an image. It is not isolated, and the escalation
// query (which starts from an Asset-labelled workload) is no answer for it.
test("a package finding with dependents and installs is never isolated or escalation-clean", async () => {
  const pkg = "pkg:pypi/brotli@1.0.9";
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () =>
      HttpResponse.json({
        ...context, resource_id: pkg, resource_type: "package", source: "supply_chain",
        blast: { count: 0, known: true }, impact: { dependents: 1, dependents_known: true },
        factors_as_of: new Date(Date.now() - 3 * 3600 * 1000).toISOString(),
      }),
    ),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get(`/api/assets/${encodeURIComponent(pkg)}/locations`, () =>
      HttpResponse.json({
        asset_id: pkg, image_count: 1, running_image_count: 0, accounts: [], truncated: false, running_truncated: false,
        running_gap: "17 container runtimes have no workload inventory (10 EKS clusters, 7 Lambda functions)",
        other_runner_count: 0, other_runners_known: true, other_runners_at_least: false,
        images: [{
          id: "image/sha256:abc", repository: "app", digest: "sha256:abc", in_registry: true, in_registry_known: true,
          running_count: 0, running_known: false, running: [], owner_known: false, owners: [],
        }],
      }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f1");

  expect(await screen.findByText(/not isolated: 1 dependent, installed in 1 image/)).toBeInTheDocument();
  expect(screen.queryByText(/Isolated — no reachable assets/)).not.toBeInTheDocument();
  expect(screen.queryByText("No assumable high-risk roles found")).not.toBeInTheDocument();
  expect(screen.getAllByText(/running: unknown — 17 container runtimes/).length).toBeGreaterThan(0);
  expect(screen.getByTestId("factors-as-of")).toHaveTextContent("as scored 3h ago");
});

test("a workload with no escalation path keeps the clean chip", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json({ ...context, resource_type: "ec2_instance" })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f1");

  expect(await screen.findByText("No assumable high-risk roles found")).toBeInTheDocument();
});

test("zero blast measured as known reads as isolated", async () => {
  withBlast({ count: 0, known: true });
  renderApp("/investigate/findings/f1");

  expect(await screen.findByText(/Isolated — no reachable assets/)).toBeInTheDocument();
});

// The blast assets' max_score is the finding rollup; when it was not read
// (risk_known false) the list says so instead of showing unscored assets as 0.
test("blast assets read risk unknown when the rollup was not read", async () => {
  const graph = {
    graph_assets: [
      { id: "i-123", name: "seed", type: "ec2_instance", max_score: 0 },
      { id: "db-1", name: "prod-db", type: "rds_instance", max_score: 0 },
    ],
    graph_edges: [{ src_id: "i-123", dst_id: "db-1", edge_type: "connected_via_sg" }],
  };
  for (const [riskKnown, score] of [[false, 0], [true, 88]] as const) {
    const blast = {
      ...context.blast, known: true, count: 1, risk_known: riskKnown,
      graph_assets: graph.graph_assets.map((a) => (a.id === "db-1" ? { ...a, max_score: score } : a)),
      graph_edges: graph.graph_edges,
    };
    server.use(
      meHandler("viewer"),
      http.get("/api/findings/f1", () => HttpResponse.json({ ...context, blast })),
      http.get("/api/beliefs/f1", () => HttpResponse.json(belief)),
      http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
    );
    const { unmount } = renderApp("/investigate/findings/f1");
    expect(await screen.findByText("prod-db")).toBeInTheDocument();
    if (riskKnown) {
      expect(screen.getByText("88")).toBeInTheDocument();
      expect(screen.queryByText("risk unknown")).not.toBeInTheDocument();
    } else {
      expect(screen.getByText("risk unknown")).toBeInTheDocument();
    }
    unmount();
  }
});

// The affected resource links to its asset page; it was plain text, so a
// posture or GuardDuty finding page had no way to the asset.
test("the affected resource links to its asset page", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => HttpResponse.json(belief)),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
  );
  renderApp("/investigate/findings/f1");
  const link = await screen.findByRole("link", { name: "i-123" });
  expect(link.getAttribute("href")).toBe("/investigate/assets/i-123");
});

// A must-fix fact that repeats its clause is said once, as prose, not again
// as a chip that ran off the page; a fact that adds something keeps its chip,
// and the chip wraps anywhere.
test("a belief evidence fact is not repeated, and a chip wraps", async () => {
  const reason = "known-exploited (KEV) vulnerable package — where it runs is unknown (no lineage resolved its deployment)";
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => HttpResponse.json({
      ...belief,
      provenance: "deterministic",
      evidence: [
        { clause: 'enriched risk score 97 (band "page")', source: "enrich_score", fact: "97/page" },
        { clause: reason, source: "must_fix", fact: reason },
        ...belief.evidence,
      ],
    })),
    http.get("/api/assets/i-123/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-123", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] }),
    ),
  );
  renderApp("/investigate/findings/f1");
  expect(await screen.findByText("risk score 97 (top band)")).toBeInTheDocument();
  expect(screen.queryByText("97/page")).not.toBeInTheDocument();
  expect(screen.getAllByText(reason)).toHaveLength(1);
  expect(screen.queryByText(/Deterministic: reached by grounded rules/)).not.toBeInTheDocument();
  const chip = screen.getByText("contained");
  expect(chip).not.toHaveClass("whitespace-nowrap");
  expect(chip).toHaveClass("wrap-anywhere");
});

// While the finding loads, the page shows its shape and the way back, not a
// bare "Loading…".
test("a loading finding shows a detail skeleton under the back link", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/slow", () => new Promise<Response>(() => {})),
  );
  renderApp("/investigate/findings/slow");
  expect(await screen.findByTestId("detail-skeleton")).toHaveAttribute("aria-busy", "true");
  expect(screen.getByRole("button", { name: /Findings/ })).toBeInTheDocument();
});

test("shared coverage clauses are available once and admin declarations sit beside unknown fields", async () => {
  const caveat = "container runtimes have no workload inventory";
  const known = (text: string) => ({ state: "known", text });
  const unknown = (text: string) => ({ state: "unknown", text });
  const where = {
    kind: "cloud", what: known("affected host"), location: known("account"),
    running: unknown(`running unknown (${caveat})`), exposure: unknown(`internet unknown (${caveat})`),
    blast: unknown("blast unmeasured"), origin: unknown("repo unknown"), owner: unknown("owner unknown"),
    environment: unknown("environment unknown"), fix: known("fix manually"),
  };
  server.use(meHandler("admin"), http.get("/api/findings/f1", () => HttpResponse.json({ ...context, where, remediation: "Apply a configuration change" })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })));
  renderApp("/investigate/findings/f1");
  expect(await screen.findByRole("heading", { name: "Action Plan" })).toBeInTheDocument();
  const strip = screen.getByText("Coverage & assumptions (1)").parentElement!;
  expect(within(strip).getByText(caveat)).toBeInTheDocument();
  expect(screen.getAllByText(caveat)).toHaveLength(1);
  expect(screen.getByTestId("where-running")).toHaveAttribute("data-state", "unknown");
  expect(screen.getByTestId("where-exposure")).toHaveAttribute("data-state", "unknown");
  expect(within(screen.getByTestId("where-owner")).getByRole("link", { name: "+ Declare owner" })).toHaveAttribute("href", "/settings?sub=ownership");
  expect(within(screen.getByTestId("where-origin")).getByRole("link", { name: "+ Declare repo" })).toHaveAttribute("href", "/settings?sub=knowledge");
  expect(within(screen.getByTestId("where-environment")).getByRole("link", { name: "+ Declare env" })).toHaveAttribute("href", "/settings?sub=connectors");
  fireEvent.click(screen.getByText("Coverage & assumptions (1)"));
  expect(strip).toHaveAttribute("open");
  const graphHref = screen.getByRole("link", { name: "Open in Graph →" }).getAttribute("href") ?? "";
  expect(graphHref).toContain("i-123");
  expect(graphHref).toContain("OPTIONAL");
  expect(graphHref).toContain("autorun=1");
  expect(graphHref).not.toContain("%221%22");
});

test("package findings link Open in Graph to a graph-loaded workload or repo, never a dead pkg:* query", async () => {
  const pkgFinding = {
    ...context,
    resource_id: "pkg:npm/vite@5.1.7",
    resource_type: "package",
    supply_chain: { workloads: [{ id: "arn:aws:ecs:us-east-1:111:service/app/web", type: "ecs_service" }], repo_ids: ["org/web"], running: 1 },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(pkgFinding)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/:id/locations", () => HttpResponse.json({ asset_id: "pkg:npm/vite@5.1.7", images: [], image_count: 0, running_image_count: 0, accounts: [], truncated: false, running_truncated: false, other_runner_count: 0, other_runners_known: true, other_runners_at_least: false })),
  );
  renderApp("/investigate/findings/f1");
  const link = await screen.findByRole("link", { name: "Open workload in Graph →" });
  expect(link.getAttribute("href")).toContain("service%2Fapp%2Fweb");
  expect(link.getAttribute("href")).not.toContain("pkg%3Anpm");
});

test("package findings without a graph carrier link to package locations instead of an empty graph query", async () => {
  const pkgFinding = {
    ...context,
    resource_id: "pkg:npm/vite@5.1.7",
    resource_type: "package",
    supply_chain: { workloads: [], repo_ids: [], running: 0 },
    blast: { count: 0, known: false, graph_assets: [], graph_edges: [] },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(pkgFinding)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/:id/locations", () => HttpResponse.json({ asset_id: "pkg:npm/vite@5.1.7", images: [], image_count: 0, running_image_count: 0, accounts: [], truncated: false, running_truncated: false, other_runner_count: 0, other_runners_known: true, other_runners_at_least: false })),
  );
  renderApp("/investigate/findings/f1");
  expect(await screen.findByRole("link", { name: "View package locations →" })).toHaveAttribute("href", "/investigate/assets/pkg%3Anpm%2Fvite%405.1.7");
  expect(screen.queryByRole("link", { name: /in Graph/ })).not.toBeInTheDocument();
});

test("cloud account findings link to filtered account assets instead of a dead asset or graph node", async () => {
  const known = { state: "known", text: "AWS account 237124340075", links: [{ kind: "asset", id: "237124340075", label: "237124340075" }] };
  const acctFinding = {
    ...context,
    resource_id: "237124340075",
    resource_type: "aws_account",
    where: {
      kind: "cloud", what: known, location: known, running: { state: "not_applicable", text: "does not apply" },
      exposure: { state: "unknown", text: "unknown" }, blast: { state: "unknown", text: "unknown" },
      origin: { state: "unknown", text: "unknown" }, owner: { state: "unknown", text: "unknown" },
      environment: { state: "unknown", text: "unknown" }, fix: { state: "known", text: "review spend" },
    },
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json(acctFinding)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
  );
  renderApp("/investigate/findings/f1");
  const acctBtn = await screen.findByRole("link", { name: "View account assets →" });
  expect(decodeURIComponent(acctBtn.getAttribute("href") ?? "")).toContain("/investigate/assets?account_id=");
  expect(decodeURIComponent(acctBtn.getAttribute("href") ?? "")).toContain("237124340075");
  expect(screen.queryByRole("link", { name: /in Graph/ })).not.toBeInTheDocument();
  const whereLink = screen.getByRole("link", { name: "237124340075 →" });
  expect(decodeURIComponent(whereLink.getAttribute("href") ?? "")).toContain("/investigate/assets?account_id=");
  expect(decodeURIComponent(whereLink.getAttribute("href") ?? "")).toContain("237124340075");
});

test("a repeated live blast limitation remains accessible once without turning unknown into no", async () => {
  const reason = "identity policy data-plane access is not modelled";
  const known = { state: "known", text: "recorded" };
  const where = { kind: "cloud", what: known, location: known, running: known, exposure: known,
    blast: { state: "unknown", text: `unknown: ${reason}` }, origin: known, owner: known, environment: known, fix: known };
  server.use(meHandler("viewer"), http.get("/api/findings/f1", () => HttpResponse.json({ ...context, where, blast: { count: 0, known: false, unmeasured_reason: reason } })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })));
  renderApp("/investigate/findings/f1");
  expect(await screen.findByText("Coverage & assumptions (1)")).toBeInTheDocument();
  expect(screen.getAllByText(reason)).toHaveLength(1);
  expect(screen.getByTestId("where-blast")).toHaveAttribute("data-state", "unknown");
  expect(screen.getByText(/Blast radius unmeasured: see Coverage/)).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /\+ Declare/ })).not.toBeInTheDocument();
});

test("notes and code fix reads start while the finding context is loading", async () => {
  let notes = false;
  let fixes = false;
  server.use(meHandler("viewer"),
    http.get("/api/findings/f1", () => new Promise<never>(() => {})),
    http.get("/api/notes", () => { notes = true; return HttpResponse.json([]); }),
    http.get("/api/findings/f1/code-fix", () => { fixes = true; return HttpResponse.json({ links: [] }); }),
  );
  renderApp("/investigate/findings/f1");
  await import("@testing-library/react").then(({ waitFor }) => waitFor(() => { expect(notes).toBe(true); expect(fixes).toBe(true); }));
  expect(screen.queryByRole("heading", { name: context.title })).not.toBeInTheDocument();
});

test("a finding refusal does not render notes or code fixes", async () => {
  server.use(meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json({ detail: "not in scope" }, { status: 403 })),
    http.get("/api/notes", () => HttpResponse.json([{ body: "restricted note" }])),
    http.get("/api/findings/f1/code-fix", () => HttpResponse.json({ links: [] })),
  );
  renderApp("/investigate/findings/f1");
  expect(await screen.findByText(/not in scope/)).toBeInTheDocument();
  expect(screen.queryByText("restricted note")).not.toBeInTheDocument();
});

test("manage keeps admin resolve and suppress confirmations behind a disclosure", async () => {
  server.use(meHandler("admin"),
    http.get("/api/findings/f1", () => HttpResponse.json(context)),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
  );
  renderApp("/investigate/findings/f1");
  const manage = await screen.findByText("Manage");
  expect(manage.closest("details")).not.toHaveAttribute("open");
  fireEvent.click(manage);
  expect(screen.getByRole("button", { name: "Suppress" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Resolve" }));
  expect(screen.getByPlaceholderText("Reason (required)…")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Confirm" })).toBeDisabled();
});


test.each([
  ["viewer", { is_suppressed: true, suppression_known: true, suppression_expires_at: "2027-01-01T00:00:00Z" }, /suppressed until/],
  ["admin", { is_suppressed: true, suppression_known: true, suppression_expires_at: "2027-01-01T00:00:00Z" }, /suppressed until/],
  ["viewer", { suppression_known: false }, /suppression status unavailable/],
  ["admin", { suppression_known: false }, /suppression status unavailable/],
  ["viewer", { resolved_at: "2027-01-01T00:00:00Z" }, /Resolved/],
  ["admin", { resolved_at: "2027-01-01T00:00:00Z" }, /Resolved/],
])("finding status is visible outside Manage for %s: %s", async (role, state, label) => {
  server.use(meHandler(role as "admin" | "viewer"), http.get("/api/findings/f1", () => HttpResponse.json({ ...context, ...state })), http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })));
  renderApp("/investigate/findings/f1");
  const status = (await screen.findAllByText(label)).find((element) => !element.closest("details"));
  expect(status).toBeDefined();
  expect(status).toBeVisible();
});
