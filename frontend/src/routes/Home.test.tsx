import { delay, http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const summaryData = { total: 100, by_severity: { critical: 7, high: 31 }, by_band: { page: 4, high: 20, pipeline: 50, monitor: 26 }, unenriched: 0, by_must_fix_class: { must_fix: 1, elevated: 3 }, quick_wins: 2 };
const complianceData = { total: 31, passing: 10, failing: 14, partial: 0, not_assessed: 4, out_of_scope: 3, controls: [] };
const connectorData = [
  { id: "c1", type: "aws", name: "aws-1", sync_status: "ok", health: "ok", last_synced_at: "2026-06-15T00:00:00Z" },
  { id: "c2", type: "aws", name: "aws-2", sync_status: "pending", health: "pending", last_synced_at: null },
];
const decisionData = { items: [], next_cursor: "" };
const clusterData = {
  items: [
    { check_id: "CVE-2023-44487", title: "HTTP/2 Stream Cancellation Attack", severity: "critical",
      source: "supply_chain", max_score: 81, worst_band: "page", instances: 10, resources: 10,
      known_exploited: true, last_detected: "2026-06-10T00:00:00Z" },
  ],
};
const assetSummaryData = { total: 4000, by_provider: { aws: 3000, gcp: 1000 }, by_type: {} };
// exposedView is GET /api/drift/view?exposed=true: Drift's Exposure only filter.
function exposedView(byKind: { value: string; count: number }[], complete = true) {
  return {
    since: "24h", complete, window_ceiling: 20000, scanned: 1, total: byKind.reduce((n, b) => n + b.count, 0), hidden: 0,
    by_kind: byKind, facets: { providers: [], accounts: [], regions: [], asset_types: [] },
    groups: [], groups_total: 0, events: [], events_total: 0, mute_hits: [],
  };
}
const driftData = {
  events: [
    { kind: "new_exposure", asset_id: "arn:aws:ec2:::i-0abc", asset_name: "prod-api-gw",
      asset_type: "ec2_instance", provider: "aws", account_id: "111122223333",
      detected_at: "2026-06-26T08:00:00Z", findings_count: 2, max_score: 84, findings_known: true,
      why: "Security group 0.0.0.0/0 added on port 22" },
  ],
};

function baseHandlers() {
  return [
    meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json(summaryData)),
    http.get("/api/compliance", () => HttpResponse.json(complianceData)),
    http.get("/api/connectors", () => HttpResponse.json(connectorData)),
    http.get("/api/decisions", () => HttpResponse.json(decisionData)),
    http.get("/api/findings/clusters", () => HttpResponse.json(clusterData)),
    http.get("/api/assets/summary", () => HttpResponse.json(assetSummaryData)),
    http.get("/api/drift/events", () => HttpResponse.json(driftData)),
    http.get("/api/drift/view", () => HttpResponse.json(exposedView([{ value: "new_exposure", count: 1 }]))),
    http.get("/api/queue/summary", () => HttpResponse.json({ proposals: 0, verdicts: 0 })),
    // The must-fix worklist behind the "Fix now" action card.
    http.get("/api/findings", () =>
      HttpResponse.json({ items: [{ id: "mf1" }, { id: "mf2" }], next_cursor: "" })),
  ];
}

test("shows shaped placeholders for pending cards and signals", async () => {
  server.use(...baseHandlers(),
    http.get("/api/findings/summary", async () => { await delay(250); return HttpResponse.json(summaryData); }),
    http.get("/api/findings/clusters", async () => { await delay(250); return HttpResponse.json(clusterData); }));
  renderApp("/home");
  expect((await screen.findAllByLabelText("Loading action")).length).toBeGreaterThan(0);
  expect(await screen.findByLabelText("Loading signals")).toHaveAttribute("aria-busy", "true");
  expect(await screen.findByText("top-band findings")).toBeInTheDocument();
});

test("renders the posture snapshot with key metrics", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  // Tiles carry one number + one plain-language label each.
  expect(await screen.findByText("in-scope benchmark controls passing")).toBeInTheDocument();
  // Out-of-scope controls (clouds with no connector) leave the denominator.
  expect(await screen.findByText("10 of 28")).toBeInTheDocument();
  expect(await screen.findByText("lower-risk findings (monitor)")).toBeInTheDocument();
  expect(await screen.findByText("connectors synced")).toBeInTheDocument();

  // Top risks section with the cluster
  expect(await screen.findByText("HTTP/2 Stream Cancellation Attack")).toBeInTheDocument();
  expect(screen.getByText("KEV")).toBeInTheDocument();
});

// The Must-fix tab never holds a finding scored below the pipeline threshold,
// so the tile that counts them opens All.
test("the below-threshold tile opens the All view", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  const label = await screen.findByText("lower-risk findings (monitor)");
  const search = new URLSearchParams(label.closest("a")?.getAttribute("href")?.split("?")[1]);
  expect(search.get("view")).toBe("all");
  // The Findings page sends band=monitor to the server and leads with the
  // summary's by_band monitor, the tile's own count (Findings.test.tsx).
  expect(search.get("band")).toBe("monitor");
  await waitFor(() => expect(label.closest("a")?.textContent).toContain(String(summaryData.by_band.monitor)));
});

test("action cards lead with the page-band count and a quiet decide state", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  // The hero headline is the page band (4), not the page+high aggregate (24),
  // and it says so: it is the score band, not the Must-fix class.
  expect(await screen.findByText("top-band findings")).toBeInTheDocument();
  expect(screen.queryByText(/need a fix now/)).not.toBeInTheDocument();
  expect(await screen.findByText("4")).toBeInTheDocument();
  expect(screen.queryByText("24")).not.toBeInTheDocument();
  // Empty queue → the verdicts card is in its quiet zero state.
  expect(await screen.findByText(/nothing parked for you/)).toBeInTheDocument();
});

// Each of the two finding cards says in one plain line what it counts, with no
// internal terms ("score band", "the Urgent set", "pipeline threshold").
test("the urgent and top-band cards explain themselves in one line each", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  expect(await screen.findByText("Urgent: proven exploitable or actively attacked.")).toBeInTheDocument();
  expect(screen.getByText("Top band (81+), as Findings names it: highest risk scores, not yet proven.")).toBeInTheDocument();
  // Findings calls 61+ the High band; 81+ is its Top band, so Home names it so.
  expect(screen.queryByText(/high-score/)).not.toBeInTheDocument();
  expect(screen.queryByText(/score band, not the Urgent set/)).not.toBeInTheDocument();
  expect(screen.queryByText(/separate, evidence-based set/)).not.toBeInTheDocument();
  expect(screen.queryByText(/pipeline threshold/)).not.toBeInTheDocument();
});

test("shows compliance failing count", async () => {
  server.use(...baseHandlers());
  renderApp("/");
  // total - passing (18) folded the 4 unassessed controls into "failing".
  expect(await screen.findByText("14 failing · 4 not assessed")).toBeInTheDocument();
  expect(screen.queryByText(/18 failing/)).not.toBeInTheDocument();
});

// The card's link opens the set its number counts: the page band on All, not
// the Must-fix class tab.
test("the top-band card links to the page band filter", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  const link = (await screen.findByText("top-band findings")).closest("a");
  expect(link).toHaveAttribute("href", "/investigate/findings?view=all&band=page&grouped=false");
});

// Home's verdict card counts the open queue; the footer counts the decision
// trail. The two are labelled apart, and the trail is never "awaiting".
test("the verdict card counts the queue and the trail reads as history", async () => {
  server.use(
    http.get("/api/queue/summary", () => HttpResponse.json({ proposals: 3, verdicts: 2 })),
    http.get("/api/decisions/summary", () => HttpResponse.json({
      total: 2000, observed: 0, escalated: 1258, parked_for_approval: 30, suppressed_by_verdict: 0, quick_wins: 0,
      unique_resources: 0, action_classes: {}, confidence_bands: {}, escalation_reasons: {}, confidence_reasons: {},
      cold_start_escalations: 0, hotspots: [],
    })),
    ...baseHandlers(),
  );
  renderApp("/");

  // 3 proposals, two of one pattern: 2 verdicts.
  expect(await screen.findByText("verdicts await you")).toBeInTheDocument();
  expect(screen.getByText(/Covering 3 agent proposals/)).toBeInTheDocument();
  expect(await screen.findByText(/1,258 escalated · 30 parked, all time/)).toBeInTheDocument();
  expect(screen.queryByText(/awaiting approval/)).not.toBeInTheDocument();
});

// A cut scan counts only the decisions it read, so the card says "at least".
test("the verdict card reads 'at least' when the queue scan was cut", async () => {
  server.use(
    http.get("/api/queue/summary", () => HttpResponse.json({
      proposals: 548, proposals_lower_bound: true, verdicts: 528, verdicts_lower_bound: true,
      truncated: true, decisions_total: 4138, decisions_read: 1000,
    })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("at least 528")).toBeInTheDocument();
  expect(screen.getByText(/Covering at least 548 agent proposals/)).toBeInTheDocument();
});

// A cut scan whose read decisions all closed counts zero among those read:
// the card says verdicts may wait and how much was read, with no number (a
// floor of 0 is none), never "No verdicts waiting".
test.each([
  { name: "truncated", body: { truncated: true } },
  { name: "proposals_lower_bound", body: { proposals_lower_bound: true } },
])("a zero count from a cut scan ($name) is not 'No verdicts waiting'", async ({ body }) => {
  server.use(
    http.get("/api/queue/summary", () => HttpResponse.json({
      proposals: 0, verdicts: 0, decisions_total: 5000, decisions_read: 1000, ...body,
    })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("Verdicts may await you")).toBeInTheDocument();
  expect(screen.getByText(/only 1,000 of 5,000 pending decisions were read: open the queue/)).toBeInTheDocument();
  expect(screen.queryByText(/at least 0/)).not.toBeInTheDocument();
  expect(screen.queryByText("No verdicts waiting")).not.toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Verdicts may await you/ })).toHaveAttribute("href", "/decisions");
});

test("shows connectors with pending count", async () => {
  server.use(...baseHandlers());
  renderApp("/");
  // 1 ok, 1 pending → "1/2" in the metric card
  expect(await screen.findByText("1/2")).toBeInTheDocument();
});

test("shows empty top risks message when all findings are monitor band", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json(summaryData)),
    http.get("/api/compliance", () => HttpResponse.json(complianceData)),
    // All connectors synced (no pending) so we get the happy-path empty state.
    http.get("/api/connectors", () => HttpResponse.json([
      { id: "c1", type: "aws", name: "aws-1", sync_status: "ok", health: "ok", last_synced_at: "2026-06-15T00:00:00Z" },
    ])),
    http.get("/api/decisions", () => HttpResponse.json(decisionData)),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [
      { check_id: "aws-privesc-01", title: "IAM expected", severity: "critical",
        source: "cspm", max_score: 20, worst_band: "monitor", instances: 5, resources: 5,
        known_exploited: false, last_detected: "2026-06-10T00:00:00Z" },
    ]})),
    http.get("/api/assets/summary", () => HttpResponse.json(assetSummaryData)),
    http.get("/api/drift/events", () => HttpResponse.json({ events: [] })),
  );
  renderApp("/");
  expect(await screen.findByText((content) => content.includes("No actionable findings right now"))).toBeInTheDocument();
});

test("surfaces the loops footer and recent drift", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  // The four loops survive as a single quiet footer line of links.
  expect(await screen.findByText("Sense")).toBeInTheDocument();
  expect(screen.getByText("Learn")).toBeInTheDocument();
  // Recent changes (drift) section with the new exposure.
  expect(await screen.findByText("Recent changes")).toBeInTheDocument();
  expect(screen.getByText("prod-api-gw", { exact: false })).toBeInTheDocument();
  expect(screen.getByText("Now exposed")).toBeInTheDocument();
});

// The Correlate fact reads the measured build state: a wired engine with no
// loaded graph used to show "graph ready", and its zero counts "0 nodes".
test("footer shows graph not ready, not 0 nodes, while no build is loaded", async () => {
  server.use(
    ...baseHandlers(),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_ready", node_count: 0 })),
    http.get("/api/graph/stats", () =>
      HttpResponse.json({ nodes: { assets: 0, roles: 0, repos: 0 }, last_rebuilt: null, ready: false })),
  );
  renderApp("/");
  expect(await screen.findByText("graph not ready")).toBeInTheDocument();
  expect(screen.queryByText(/^0 nodes/)).not.toBeInTheDocument();
});

test("footer shows the node count once the graph is ready", async () => {
  server.use(
    ...baseHandlers(),
    http.get("/api/graph/stats", () =>
      HttpResponse.json({ nodes: { assets: 1200, roles: 300, repos: 0 }, last_rebuilt: "2026-10-01T12:00:00Z", ready: true })),
  );
  renderApp("/");
  expect(await screen.findByText(/^1\.5k nodes/)).toBeInTheDocument();
});

test("with no connectors it prompts for a first source instead of reading as all clear", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [] })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("Connect your first source")).toBeInTheDocument();
  expect(await screen.findByText("connect a source to evaluate controls")).toBeInTheDocument();
  expect(screen.queryByText(/No actionable findings right now/)).not.toBeInTheDocument();
});

test("with connectors configured it does not show the first-run prompt", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  expect(await screen.findByText("connectors synced")).toBeInTheDocument();
  expect(screen.queryByText("Connect your first source")).not.toBeInTheDocument();
});

const okConnector = { id: "c1", type: "aws", name: "aws-1", sync_status: "ok", health: "ok", last_synced_at: "2026-06-15T00:00:00Z", stale: false, partially_stale: false };
const monitorOnlyClusters = { items: [
  { check_id: "aws-privesc-01", title: "IAM expected", severity: "critical", source: "cspm", max_score: 20,
    worst_band: "monitor", instances: 5, resources: 5, known_exploited: false, last_detected: "2026-06-10T00:00:00Z" },
] };

test.each([
  ["stale", { stale: true, health: "stale" }, "1 stale"],
  ["partially stale", { partially_stale: true, health: "partial" }, "1 partial"],
  ["finished partial (a missing permission)", { sync_error: "iam: AccessDenied on GetAccountAuthorizationDetails", health: "partial" }, "1 partial"],
  // Cut short by its time budget: not complete, so not synced, but in progress rather than failed.
  ["in progress (a time budget)", { sync_error: "read 400 of 1000 repositories", health: "in_progress", partial_cause: "budget" }, "1 in progress"],
  // A deploy cut the last sync off: retried, but not synced.
  ["interrupted (a worker restart)", { sync_status: "interrupted", sync_error: "context canceled", health: "interrupted" }, "1 interrupted, retrying"],
])("a connector with sync ok but %s is not counted as synced and the banner is not an all-clear", async (_n, flags, sub) => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([{ ...okConnector, ...flags }])),
    http.get("/api/findings/clusters", () => HttpResponse.json(monitorOnlyClusters)),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("0/1")).toBeInTheDocument();
  expect(screen.getByText(sub)).toBeInTheDocument();
  expect(await screen.findByText(/connectors not fully synced/)).toBeInTheDocument();
  expect(screen.queryByText(/No actionable findings right now/)).not.toBeInTheDocument();
});

test("an errored connector is listed as failed, not pending", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([{ ...okConnector, sync_status: "error", health: "error" }])),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("1 failed")).toBeInTheDocument();
  expect(screen.queryByText(/pending sync/)).not.toBeInTheDocument();
});

test("a failed clusters query shows the error and never the all-clear banner", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([okConnector])),
    http.get("/api/findings/clusters", () => HttpResponse.json({ detail: "boom" }, { status: 500 })),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("Could not load findings.")).toBeInTheDocument();
  expect(screen.queryByText(/No actionable findings right now/)).not.toBeInTheDocument();
});

test("a fully synced connector still reads as synced with the all-clear banner", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([okConnector])),
    http.get("/api/findings/clusters", () => HttpResponse.json(monitorOnlyClusters)),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("1/1")).toBeInTheDocument();
  expect(await screen.findByText(/No actionable findings right now/)).toBeInTheDocument();
});

test("a failed verdict queue shows an error, not 'No verdicts waiting'", async () => {
  server.use(
    http.get("/api/queue/summary", () => HttpResponse.json({ detail: "boom" }, { status: 500 })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("Could not load the verdict queue")).toBeInTheDocument();
  expect(screen.queryByText("No verdicts waiting")).not.toBeInTheDocument();
  expect(screen.queryByText(/nothing parked for you/)).not.toBeInTheDocument();
});

test("a failed findings summary shows an error, not 'Nothing needs a fix right now'", async () => {
  server.use(
    http.get("/api/findings/summary", () => HttpResponse.json({ detail: "boom" }, { status: 500 })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect((await screen.findAllByText("Could not load findings")).length).toBeGreaterThan(0);
  expect(screen.queryByText("Nothing needs a fix right now")).not.toBeInTheDocument();
});

test("an empty queue that loaded still reads as no verdicts waiting", async () => {
  server.use(...baseHandlers());
  renderApp("/");
  expect(await screen.findByText("No verdicts waiting")).toBeInTheDocument();
});

test("unscored findings with an empty page band say not scored yet, never nothing needs a fix", async () => {
  server.use(
    http.get("/api/findings/summary", () => HttpResponse.json({ total: 40, by_severity: {}, by_band: {}, unenriched: 40 })),
    ...baseHandlers(),
  );
  renderApp("/");

  const headline = await screen.findByText("40 findings not scored yet");
  expect(headline).toHaveClass("text-amber");
  expect(headline).not.toHaveClass("text-emerald");
  expect(screen.queryByText("Nothing needs a fix right now")).not.toBeInTheDocument();
  expect(screen.queryByText(/No open finding scores/)).not.toBeInTheDocument();
});

test("a fully scored account with an empty page band keeps the all-clear card", async () => {
  server.use(
    http.get("/api/findings/summary", () =>
      HttpResponse.json({ total: 10, by_severity: {}, by_band: { high: 4, pipeline: 3, monitor: 3 }, unenriched: 0 })),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("Nothing needs a fix right now")).toHaveClass("text-emerald");
});

test("a ready graph with almost no nodes beside a real inventory says correlation is pending", async () => {
  server.use(
    ...baseHandlers(),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", node_count: 2 })),
  );
  renderApp("/");
  expect(await screen.findByText(/graph not built from your inventory yet \(correlation pending\)/)).toBeInTheDocument();
});

test("a ready graph far smaller than the inventory is not flagged when it has real nodes", async () => {
  server.use(
    ...baseHandlers(),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", node_count: 300 })),
    http.get("/api/graph/stats", () =>
      HttpResponse.json({ nodes: { assets: 300, roles: 0, repos: 0 }, last_rebuilt: "2026-10-01T12:00:00Z", ready: true })),
  );
  renderApp("/");
  expect(await screen.findByText(/^300 nodes/)).toBeInTheDocument();
  expect(screen.queryByText(/correlation pending/)).not.toBeInTheDocument();
});

// A disabled connector is neither synced nor partial: it stays out of Home's
// ratio and issue line, whatever note its last sync left.
test("a disabled connector is not counted as partial or unsynced", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([
      okConnector,
      { ...okConnector, id: "c2", name: "off", enabled: false, sync_error: "AccessDenied", health: "disabled" },
    ])),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText("1/1")).toBeInTheDocument();
  expect(screen.queryByText(/partial/)).not.toBeInTheDocument();
});

// A Signals row used to link to ?q=<check> with no view, which opened the
// Must-fix class tab, whose empty state hid the very finding clicked. The
// title opens the row's highest-scored finding; without one it opens All.
test("a signal row opens its top finding, or its instances on the All view", async () => {
  server.use(
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [
      { ...clusterData.items[0], top_finding_id: "f-top" },
      { ...clusterData.items[0], check_id: "CVE-2025-0001", title: "Brotli decompression bomb", top_finding_id: undefined },
    ] })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect((await screen.findByText("HTTP/2 Stream Cancellation Attack")).closest("a")).toHaveAttribute("href", "/investigate/findings/f-top");
  const fallback = screen.getByText("Brotli decompression bomb").closest("a")?.getAttribute("href") ?? "";
  expect(fallback).toContain("view=all");
  expect(fallback).toContain("q=CVE-2025-0001");
  expect(screen.getByText("View all findings →").closest("a")).toHaveAttribute("href", "/investigate/findings?view=all");
});

// A group's fix was its top instance's, which could contradict the fix of
// the instance beside it. When the instances disagree the row says so.
test("a signal row whose instances carry different fixes does not show one as the group's", async () => {
  server.use(
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [
      { ...clusterData.items[0], remediation_differs: true },
    ] })),
    ...baseHandlers(),
  );
  renderApp("/");

  fireEvent.click(await screen.findByTitle("Expand"));
  expect(screen.getByText(/fixes differ per instance/)).toBeInTheDocument();
});

// "Nothing newly exposed" comes from a kind=new_exposure read, not from a
// capped feed a burst of first sightings can fill.
test("Home counts new exposures from their own read, not the capped feed", async () => {
  const sighting = { ...driftData.events[0], kind: "new_asset", asset_id: "i-new", asset_name: "new-host" };
  server.use(
    http.get("/api/drift/events", ({ request }) => {
      if (new URL(request.url).searchParams.get("kind") === "new_exposure") return HttpResponse.json({ ...driftData, truncated: false });
      return HttpResponse.json({ events: Array.from({ length: 200 }, (_, i) => ({ ...sighting, asset_id: `i-${i}` })), truncated: true });
    }),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("1 newly exposed")).toBeInTheDocument();
  expect(screen.queryByText("nothing newly exposed")).not.toBeInTheDocument();
});

// Drift's Exposure only filter lists a first-seen asset with a public address
// (a new Elastic IP); Home counts it too, from the same read, so the two
// pages and MCP summarize_drift exposed=true agree.
test("Home counts first-seen assets with a public IP as Drift's exposure filter does", async () => {
  let asked: URLSearchParams | undefined;
  server.use(
    http.get("/api/drift/view", ({ request }) => {
      asked = new URL(request.url).searchParams;
      return HttpResponse.json(exposedView([{ value: "new_asset", count: 7 }], false));
    }),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("7+ first seen with a public IP")).toBeInTheDocument();
  expect(screen.queryByText("nothing newly exposed")).not.toBeInTheDocument();
  expect(asked?.get("exposed")).toBe("true");
  expect(asked?.get("since")).toBe("24h");
});

test("Home says newly exposed is unknown when the exposure read fails", async () => {
  server.use(http.get("/api/drift/view", () => new HttpResponse(null, { status: 500 })), ...baseHandlers());
  renderApp("/");
  expect(await screen.findByText("newly exposed: unknown")).toBeInTheDocument();
});

test.each([false, true])("Home distinguishes an incomplete exposure window from an empty complete window (complete=%s)", async (complete) => {
  server.use(http.get("/api/drift/view", () => HttpResponse.json(exposedView([], complete))), ...baseHandlers());
  renderApp("/");
  expect(await screen.findByText(complete ? "nothing newly exposed" : "newly exposed: unknown (window incomplete)")).toBeInTheDocument();
  if (!complete) expect(screen.queryByText("nothing newly exposed")).not.toBeInTheDocument();
});

// A capped feed of first sightings holds none of the changes; Recent changes
// ranks the changes' own read, so the worst change still leads.
test("Home's Recent changes show a change the capped feed left out", async () => {
  const sighting = { ...driftData.events[0], kind: "new_asset", asset_id: "i-new", asset_name: "new-host" };
  const change = { ...driftData.events[0], kind: "changed", asset_id: "i-moved", asset_name: "moved-host", field: "name" };
  server.use(
    http.get("/api/drift/events", ({ request }) => {
      const kind = new URL(request.url).searchParams.get("kind");
      if (kind === "new_exposure") return HttpResponse.json({ events: [], truncated: false });
      if (kind === "changed") return HttpResponse.json({ events: [change], truncated: false });
      return HttpResponse.json({ events: Array.from({ length: 200 }, (_, i) => ({ ...sighting, asset_id: `i-${i}` })), truncated: true });
    }),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("moved-host")).toBeInTheDocument();
});

// A feed the server cut below the 200 limit (truncated) is a floor: the tile
// and the Recent changes note say "+" and capped, never an exact count.
test("Home marks a truncated drift feed as capped even below 200", async () => {
  const sighting = { ...driftData.events[0], kind: "new_asset", asset_id: "i-new", asset_name: "new-host" };
  // The first matching handler wins, so the drift override goes before the base set.
  server.use(
    http.get("/api/drift/events", ({ request }) => {
      if (new URL(request.url).searchParams.get("kind") === "new_exposure") return HttpResponse.json({ events: [], truncated: false });
      return HttpResponse.json({ events: Array.from({ length: 145 }, (_, i) => ({ ...sighting, asset_id: `i-${i}` })), truncated: true });
    }),
    ...baseHandlers(),
  );
  renderApp("/");
  expect(await screen.findByText("145+")).toBeInTheDocument();
  expect(screen.getByText(/145\+ inventory and exposure changes in the last 24 hours \(capped/)).toBeInTheDocument();
});

// Home's Urgent card is the Urgent tab's count and opens that tab; the top
// score band is a separate card labelled as a band, opening All on it.
test("the Urgent card counts the must_fix class and opens the Urgent tab", async () => {
  server.use(...baseHandlers());
  renderApp("/");
  const card = (await screen.findByText("urgent finding")).closest("a");
  expect(card).toHaveAttribute("href", "/investigate/findings?view=urgent");
  expect(card).toHaveTextContent("1");
  const band = screen.getByText("top-band findings").closest("a");
  expect(band).toHaveAttribute("href", "/investigate/findings?view=all&band=page&grouped=false");
});

// Before the connector list and the summary arrive, their tiles show no
// numbers: a 0/0 or "0 more in the pipeline" while loading reads as data.
test("tiles show no zeros while their data is loading", async () => {
  server.use(
    ...baseHandlers(),
    http.get("/api/connectors", () => new Promise<never>(() => {})),
    http.get("/api/findings/summary", () => new Promise<never>(() => {})),
  );
  renderApp("/");
  expect(await screen.findByText("connectors synced")).toBeInTheDocument();
  expect(screen.queryByText("0/0")).not.toBeInTheDocument();
  expect(screen.queryByText(/0 more in the pipeline/)).not.toBeInTheDocument();
});

// Home asks for counts and the few rows it shows, never the full lists behind
// them: the queue's summary, five decisions, the worst clusters.
test("Home requests only what it displays", async () => {
  const urls: string[] = [];
  server.events.on("request:start", ({ request }) => {
    urls.push(new URL(request.url).pathname + new URL(request.url).search);
  });
  server.use(...baseHandlers());
  renderApp("/");
  expect(await screen.findByText("1/2")).toBeInTheDocument();
  expect(await screen.findByText("HTTP/2 Stream Cancellation Attack")).toBeInTheDocument();
  server.events.removeAllListeners();

  expect(urls).toContain("/api/queue/summary");
  expect(urls).not.toContain("/api/queue");
  expect(urls).toContain("/api/decisions?limit=5");
  expect(urls).not.toContain("/api/decisions");
  expect(urls).toContain("/api/findings/clusters?limit=20");
  expect(urls).not.toContain("/api/findings/clusters");
});

// Before the decisions and connectors arrive, Home says it is loading: an
// unanswered request must not read as "nothing decided yet" or an empty "—".
test("the freshness line and Decide footer show loading, not empty, before data arrives", async () => {
  server.use(
    http.get("/api/connectors", async () => { await delay("infinite"); return HttpResponse.json([]); }),
    http.get("/api/decisions/summary", async () => { await delay("infinite"); return HttpResponse.json({}); }),
    http.get("/api/decisions", async () => { await delay("infinite"); return HttpResponse.json(decisionData); }),
    ...baseHandlers(),
  );
  renderApp("/");

  // The rest of the page has answered; only the held reads are still out.
  expect(await screen.findByText("HTTP/2 Stream Cancellation Attack")).toBeInTheDocument();
  expect(screen.getByText("synced loading… · last decision loading…")).toBeInTheDocument();
  expect(screen.queryByText("nothing decided yet")).not.toBeInTheDocument();
  expect(screen.queryByText(/last decision —/)).not.toBeInTheDocument();
  expect(screen.getByText("Decide").closest("a")).toHaveTextContent("Decideloading…");
  expect(screen.getByText("Learn").closest("a")).toHaveTextContent("Learnloading…");
});

// A failed decisions read is unknown, never the empty trail.
test("a failed decisions read is unavailable, not nothing decided", async () => {
  server.use(
    http.get("/api/decisions", () => HttpResponse.json({ title: "boom" }, { status: 500 })),
    ...baseHandlers(),
  );
  renderApp("/");

  expect(await screen.findByText(/last decision unknown/)).toBeInTheDocument();
  expect(screen.getByText("Decide").closest("a")).toHaveTextContent("Decideunavailable");
  expect(screen.queryByText("nothing decided yet")).not.toBeInTheDocument();
});

// Loaded and empty is its own statement.
test("an empty decision trail reads as nothing decided yet once loaded", async () => {
  server.use(...baseHandlers());
  renderApp("/");

  expect(await screen.findByText("nothing decided yet")).toBeInTheDocument();
  expect(screen.getByText(/last decision never/)).toBeInTheDocument();
});
