import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { buildSuggestions, mergeGraph, STARTER_IDS } from "./Explore";
import { CYPHER_EXAMPLES } from "../lib/queryLibrary";

test("filters the query library instantly and reports empty matches", async () => {
  server.use(meHandler("viewer"));
  renderApp("/investigate/graph");
  fireEvent.click(await screen.findByRole("button", { name: /Browse all .* queries/ }));
  const input = screen.getByRole("textbox", { name: "Filter graph queries" });
  fireEvent.change(input, { target: { value: "privesc" } });
  const example = CYPHER_EXAMPLES.find((q) => q.id === "privesc-chains")!;
  expect(screen.getAllByRole("button", { name: new RegExp(example.label) }).length).toBeGreaterThan(0);
  expect(screen.getByRole("status", { name: "" })).toHaveTextContent(/of \d+ queries/);
  fireEvent.change(input, { target: { value: "no-such-query-xyz" } });
  expect(screen.getByText("No queries match.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Clear query filter" }));
  expect(input).toHaveValue("");
  fireEvent.change(input, { target: { value: "privesc" } });
  fireEvent.keyDown(input, { key: "Escape" });
  expect(input).toHaveValue("");
  fireEvent.change(input, { target: { value: "privesc" } });
  fireEvent.click(screen.getByRole("button", { name: /Hide library/ }));
  fireEvent.click(screen.getByRole("button", { name: /Browse all .* queries/ }));
  expect(screen.getByRole("textbox", { name: "Filter graph queries" })).toHaveValue("");
});

// The Graph page is now a single Cypher workbench — no tabs.

test("cypher console runs a query and renders grouped results", async () => {
  let ran = "";
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", async ({ request }) => {
      const body = (await request.json()) as { query: string };
      ran = body.query;
      return HttpResponse.json({
        nodes: [{ id: "i-1", type: "ec2_instance", name: "web", provider: "aws", account_id: "111122223333" }],
        edges: [],
        truncated: false,
      });
    }),
  );

  renderApp("/investigate/graph");

  // Page loads directly as the workbench — no tab click needed.
  expect(await screen.findByText(/read-only/)).toBeInTheDocument();

  // Load a query from the library — chip click auto-runs it. The same example
  // can also surface as a post-result "Try:" suggestion chip, so there may be
  // more than one matching button; the quick-start row's is always first.
  fireEvent.click(screen.getAllByRole("button", { name: /High-risk exposed/ })[0]);
  await waitFor(() => expect(ran).toContain("MATCH"));

  // Results render with the group-by control.
  expect(await screen.findByText("group by")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Account" })).toBeInTheDocument();
});

test("ask-in-English generates Cypher, runs it, and shows the query", async () => {
  const generated = "MATCH (n:Asset) WHERE n.exposed RETURN n LIMIT 50";
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/nl", () =>
      HttpResponse.json({
        nodes: [{ id: "i-1", type: "ec2_instance", name: "web", provider: "aws", exposed: true }],
        edges: [],
        truncated: false,
        generated_cypher: generated,
        interpretation: "internet-exposed assets",
        not_applied: [],
        unapplied_filters: [],
      }),
    ),
  );

  renderApp("/investigate/graph");

  const input = await screen.findByPlaceholderText(/internet-exposed assets/);
  fireEvent.change(input, { target: { value: "exposed ec2 instances" } });
  fireEvent.click(screen.getByRole("button", { name: /Ask AI/ }));

  // The answer comes from the returned rows, and the question stays.
  expect(await screen.findByText(/Found 1 node/)).toBeInTheDocument();
  expect(screen.getByDisplayValue("exposed ec2 instances")).toBeInTheDocument();

  // Generated Cypher lands in the editor; results rendered.
  expect(await screen.findByDisplayValue(generated)).toBeInTheDocument();
  expect(await screen.findByText("group by")).toBeInTheDocument();
});

// Ask AI on the Graph page shows the coverage caveat MCP graph_query gives
// the same answer, once, beside the result it lands.
test("ask-in-English shows the answer's coverage warnings once", async () => {
  const w = "the question names rds_cluster, but the query filters on rds_instance instead: its answer is not a count or list of rds_cluster";
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/nl", () =>
      HttpResponse.json({
        nodes: [], edges: [], truncated: false, columns: ["n"], rows: [{ n: 51 }],
        generated_cypher: "MATCH (a:Asset {type: 'rds_instance'}) RETURN count(a) AS n",
        interpretation: "", not_applied: [], unapplied_filters: [], confirmed_only_exposure: false, warnings: [w],
      }),
    ),
  );
  renderApp("/investigate/graph");
  const input = await screen.findByPlaceholderText(/internet-exposed assets/);
  fireEvent.change(input, { target: { value: "how many rds clusters are there" } });
  fireEvent.click(screen.getByRole("button", { name: /Ask AI/ }));
  expect(await screen.findByText(w)).toBeInTheDocument();
  expect(screen.getAllByText(w)).toHaveLength(1);
});

test("aggregate query renders a scalar value, not an empty graph", async () => {
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({
        nodes: [],
        edges: [],
        truncated: false,
        columns: ["repo_count"],
        rows: [{ repo_count: 42 }],
      }),
    ),
  );

  renderApp("/investigate/graph");

  fireEvent.click(await screen.findByRole("button", { name: /High-risk exposed/ }));

  // The scalar value and its column label render — the "No results" empty state must NOT show.
  expect(await screen.findByText("42")).toBeInTheDocument();
  expect(screen.getByText("repo_count")).toBeInTheDocument();
  expect(screen.queryByText(/No results/)).not.toBeInTheDocument();
});

test("cypher console explains when the graph engine is unavailable", async () => {
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({ type: "/errors/internal", title: "Internal", status: 503, detail: "graph engine not available" }, { status: 503 }),
    ),
  );

  renderApp("/investigate/graph");

  fireEvent.click(await screen.findByRole("button", { name: /High-risk exposed/ }));

  expect(await screen.findByText(/graph engine not available|unavailable/i)).toBeInTheDocument();
});

// The banner keys on the measured build state: `ready` used to mean only that a
// Cypher runner was wired, so the banner never showed during a rebuild.
test("shows the not-ready banner while the graph is rebuilding", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_ready", node_count: 0 })),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/Graph engine not ready/)).toBeInTheDocument();
});

test("names a missing graph engine as not configured", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_configured" })),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/No graph engine configured/)).toBeInTheDocument();
});

test("shows no banner when a built graph is serving", async () => {
  server.use(meHandler("viewer"));
  renderApp("/investigate/graph");
  expect(await screen.findByText(/read-only/)).toBeInTheDocument();
  expect(screen.queryByText(/Graph engine not ready|No graph engine configured|state unknown/)).not.toBeInTheDocument();
});

test("a ready graph with almost no nodes beside a real inventory shows the correlation banner", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", node_count: 2 })),
    http.get("/api/assets/summary", () => HttpResponse.json({ total: 4000, by_provider: {}, by_type: {} })),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/Graph holds almost no assets compared with your inventory/)).toBeInTheDocument();
});

test("no correlation banner when the graph has real nodes", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", node_count: 300 })),
    http.get("/api/assets/summary", () => HttpResponse.json({ total: 4000, by_provider: {}, by_type: {} })),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/read-only/)).toBeInTheDocument();
  expect(screen.queryByText(/Graph holds almost no assets/)).not.toBeInTheDocument();
});

test.each([
  ["a near-empty graph", 2, true],
  ["a populated graph", 300, false],
])("an empty result on %s", async (_n, nodeCount, hint) => {
  server.use(
    meHandler("viewer"),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", node_count: nodeCount })),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/read-only/)).toBeInTheDocument();
  await screen.findByText(/graph engine|read-only/);
  fireEvent.click(screen.getAllByRole("button", { name: /High-risk exposed/ })[0]);

  expect(await screen.findByText(/^No results\./)).toBeInTheDocument();
  if (hint) expect(screen.getByText(/may be an empty graph rather than an empty match/)).toBeInTheDocument();
  else expect(screen.queryByText(/empty graph rather than an empty match/)).not.toBeInTheDocument();
});

test("a cypher answer's warnings show with its result", async () => {
  const note = "across the estate (not narrowed to this question's filters), 2 roles have admin policies";
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false, warnings: [note] })),
  );
  renderApp("/investigate/graph");
  fireEvent.click((await screen.findAllByRole("button", { name: /High-risk exposed/ }))[0]);
  expect(await screen.findByText(note)).toBeInTheDocument();
});

async function runExposedQueryAsTable(body: object) {
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () => HttpResponse.json(body)),
  );
  renderApp("/investigate/graph");
  fireEvent.click((await screen.findAllByRole("button", { name: /High-risk exposed/ }))[0]);
  fireEvent.click(await screen.findByRole("button", { name: /Table/ }));
}

test("table view shows the public IP and domain, and a dash when there is none", async () => {
  await runExposedQueryAsTable({
    nodes: [
      { id: "i-1", type: "ec2_instance", name: "web", provider: "aws", region: "us-east-1", public_ip: "203.0.113.7" },
      { id: "i-2", type: "ec2_instance", name: "api", provider: "aws", region: "us-east-1", domain: "api.example.com" },
      { id: "i-3", type: "ec2_instance", name: "batch", provider: "aws", region: "us-east-1" },
    ],
    edges: [],
    truncated: false,
    addresses_known: true,
  });

  expect(await screen.findByText("Address")).toBeInTheDocument();
  expect(screen.getByText("203.0.113.7")).toBeInTheDocument();
  expect(screen.getByText("api.example.com")).toBeInTheDocument();
  expect(screen.getByText("—")).toBeInTheDocument();
  expect(screen.queryByText("unknown")).not.toBeInTheDocument();
});

test("table view says unknown, not a dash, when the address lookup failed", async () => {
  await runExposedQueryAsTable({
    nodes: [{ id: "i-1", type: "ec2_instance", name: "web", provider: "aws", region: "us-east-1" }],
    edges: [],
    truncated: false,
    addresses_known: false,
  });

  expect(await screen.findByText("unknown")).toBeInTheDocument();
  expect(screen.queryByText("—")).not.toBeInTheDocument();
});

test("merging expanded nodes keeps addresses unknown unless every result was looked up", () => {
  const base = { nodes: [], edges: [], truncated: false, addresses_known: true, columns: [], rows: [] };
  expect(mergeGraph(base, [], [], true).addresses_known).toBe(true);
  expect(mergeGraph(base, [], [], false).addresses_known).toBe(false);
  expect(mergeGraph({ ...base, addresses_known: false }, [], [], true).addresses_known).toBe(false);
});

// A quick start whose data source is not connected returns nothing by
// construction: it leaves the quick-start row, and the library says why.
test("a Kubernetes quick start is hidden when no Kubernetes connector is configured", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ id: "c1", name: "aws", type: "aws" }])),
  );
  renderApp("/investigate/graph");
  expect((await screen.findAllByRole("button", { name: /High-risk exposed/ })).length).toBeGreaterThan(0);
  await waitFor(() => expect(screen.queryByRole("button", { name: "Exposed K8s workloads" })).not.toBeInTheDocument());
  fireEvent.click(screen.getByRole("button", { name: /Browse all/ }));
  expect((await screen.findAllByText(/No kubernetes connector is configured/)).length).toBeGreaterThan(0);
});

// Run from the library with no Kubernetes connector, the query's empty result
// read "No results" as if the estate had been searched and was clean.
test("a library query whose connector is missing reads not measured, not No results", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ id: "c1", name: "aws", type: "aws" }])),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false, addresses_known: true })),
  );
  renderApp("/investigate/graph");
  fireEvent.click(await screen.findByRole("button", { name: /Browse all/ }));
  fireEvent.click(await screen.findByRole("button", { name: /Exposed K8s workloads/ }));
  expect(await screen.findByText(/Not measured: no kubernetes connector is configured/)).toBeInTheDocument();
  expect(screen.queryByText(/^No results/)).not.toBeInTheDocument();
});

test("a Kubernetes quick start stays when a Kubernetes connector is configured", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ id: "c2", name: "prod", type: "kubernetes" }])),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByRole("button", { name: "Exposed K8s workloads" })).toBeInTheDocument();
});

// The table's score column is the field the quick starts filter and order on
// (n.score, graph risk), shown apart from the finding rollup (max_score).
test("table view shows graph risk beside the worst finding score", async () => {
  await runExposedQueryAsTable({
    nodes: [{ id: "role-1", type: "iam_role", name: "admin", provider: "aws", score: 91, score_known: true, max_score: 40, max_score_known: true }],
    edges: [], truncated: false, addresses_known: true,
  });
  expect(await screen.findByRole("button", { name: /Graph risk/ })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Worst finding/ })).toBeInTheDocument();
  expect(screen.getByText("91")).toBeInTheDocument();
  expect(screen.getByText("40")).toBeInTheDocument();
});

test("a Try suggestion never offers the query that just ran", () => {
  const ex = CYPHER_EXAMPLES.find((e) => e.id === "exposed-high-risk")!;
  const result = { nodes: [{ id: "i-1", type: "ec2_instance", name: "web", provider: "aws" }], edges: [], truncated: false, addresses_known: true, columns: [], rows: [] };
  expect(buildSuggestions(result, undefined).map((s) => s.id)).toContain("exposed-high-risk");
  expect(buildSuggestions(result, ex.cypher).map((s) => s.id)).not.toContain("exposed-high-risk");
});

// The empty state's starter chips were looked up by labels the library no
// longer had, so none rendered.
test("every empty-state starter names a library query", () => {
  for (const id of STARTER_IDS) expect(CYPHER_EXAMPLES.some((e) => e.id === id), id).toBe(true);
});

test("the empty state offers its starter queries", async () => {
  server.use(meHandler("viewer"));
  renderApp("/investigate/graph");
  fireEvent.click(await screen.findByRole("button", { name: "clear" }));
  expect(await screen.findByText(/Your security graph, queryable/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "DNS resolution chains" })).toBeInTheDocument();
});

test("a scalar table prints its row count once", async () => {
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({ nodes: [], edges: [], truncated: false, columns: ["type", "n"], rows: [{ type: "s3_bucket", n: 1 }, { type: "iam_role", n: 3 }] }),
    ),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText("s3_bucket")).toBeInTheDocument();
  // Innermost elements whose whole text is "2 rows" (the count can sit in a
  // child span, so own-text matching would miss it).
  const rowCounts = screen.getAllByText((_, el) =>
    el?.textContent?.trim() === "2 rows" && !Array.from(el.children).some((c) => c.textContent?.trim() === "2 rows"));
  expect(rowCounts).toHaveLength(1);
});

// "10 nodes · 10 edges" sat over an 11-row table: the table listed the
// internet node the exposure edges point at, the header did not count it.
test("the result header counts the internet node the table lists", async () => {
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({
        nodes: [
          { id: "fn-1", type: "lambda_function", name: "fn-1", provider: "aws" },
          { id: "fn-2", type: "lambda_function", name: "fn-2", provider: "aws" },
        ],
        edges: [
          { src_id: "fn-1", dst_id: "", edge_type: "ExposedToInternet" },
          { src_id: "fn-2", dst_id: "", edge_type: "ExposedToInternet" },
        ],
        truncated: false,
      }),
    ),
  );
  renderApp("/investigate/graph");
  const header = (text: string) => (_: string, el: Element | null) =>
    el?.textContent?.replace(/\s+/g, " ").trim() === text && !Array.from(el.children).some((c) => c.textContent?.replace(/\s+/g, " ").trim() === text);
  expect(await screen.findByText(header("3 nodes · 2 edges"))).toBeInTheDocument();
});

// A failed run clears the previous answer: the old "N nodes · M edges" under a
// new query's error banner reads as that query's (empty) result.
test("a failed run does not leave the previous query's result on screen", async () => {
  let calls = 0;
  server.use(
    meHandler("viewer"),
    http.post("/api/graph/cypher", () => {
      calls++;
      if (calls === 1) {
        return HttpResponse.json({
          nodes: [{ id: "i-1", type: "ec2_instance", name: "web", provider: "aws" }],
          edges: [], truncated: false, addresses_known: true,
        });
      }
      return HttpResponse.json({ type: "/errors/invalid", title: "Bad Request", status: 400, detail: "Parser exception: line 1" }, { status: 400 });
    }),
  );
  renderApp("/investigate/graph");
  expect(await screen.findByText(/nodes ·/)).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: /High-risk exposed/ })[0]);
  expect(await screen.findByText(/Parser exception/)).toBeInTheDocument();
  expect(screen.queryByText(/nodes ·/)).not.toBeInTheDocument();
});

test("an older graph response cannot overwrite a newer quick-start result", async () => {
  let release!: () => void;
  let oldStarted = false;
  let oldFinished = false;
  const blocked = new Promise<void>((resolve) => { release = resolve; });
  let requests = 0;
  server.use(meHandler("viewer"), http.post("/api/graph/cypher", async () => {
    requests++;
    const n = requests;
    if (n === 2) { oldStarted = true; await blocked; oldFinished = true; }
    return HttpResponse.json({ nodes: [], edges: [], truncated: false, columns: ["value"], rows: [{ value: n === 2 ? 111 : 222 }] });
  }));
  renderApp("/investigate/graph");
  await waitFor(() => expect(requests).toBe(1));
  fireEvent.click(screen.getAllByRole("button", { name: /High-risk exposed/ })[0]);
  await waitFor(() => expect(oldStarted).toBe(true));
  fireEvent.click(screen.getAllByRole("button", { name: /CanAssume chains/ })[0]);
  await waitFor(() => expect(requests).toBe(3));
  expect(await screen.findByText("222")).toBeInTheDocument();
  release();
  await waitFor(() => expect(oldFinished).toBe(true));
  expect(screen.queryByText("111")).not.toBeInTheDocument();
  expect(screen.getByText("222")).toBeInTheDocument();
});
