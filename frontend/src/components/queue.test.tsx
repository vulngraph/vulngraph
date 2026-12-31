import { http, HttpResponse } from "msw";
import { fireEvent, screen, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import type { QueueItem } from "../lib/api";
import { TIER_META, queueVerdicts } from "./queue";
import sharedVerdictCasesJSON from "./queueVerdicts.cases.json";

const sharedVerdictCases = sharedVerdictCasesJSON as Array<{
  name: string;
  items: Array<{ check_id?: string; title: string; action_class: string; safety_band: string }>;
  verdicts: number;
}>;

function item(over: Partial<QueueItem>): QueueItem {
  return {
    cluster_key: "ck",
    title: "t",
    action_class: "remediate",
    outcome: "escalated",
    worst_score: 50,
    blast_radius: 0,
    count: 1,
    resources: 1,
    finding_ids: ["f"],
    decided_at: "2026-07-09T00:00:00Z",
    safety_band: "risky",
    ...over,
  } as QueueItem;
}

// Switches the Decisions page over to the live-queue tab, where QueueCard
// actually renders (the "needs action" outcome filter).
async function openQueueTab() {
  const queueTab = screen.queryByRole("tab", { name: /Approval Queue/ });
  if (queueTab && queueTab.getAttribute("aria-selected") === "true") return;
  if (queueTab) {
    fireEvent.click(queueTab);
    return;
  }
  const select = screen.queryByLabelText("Show:");
  if (select) fireEvent.change(select, { target: { value: "needs_action" } });
}

// Decisions.tsx always fetches the whole-trail summary on mount; stub it so
// tests that only care about the live queue don't trip the MSW
// unhandled-request warning.
const emptySummaryHandler = http.get("/api/decisions/summary", () =>
  HttpResponse.json({
    total: 0,
    observed: 0,
    escalated: 0,
    parked_for_approval: 0,
    quick_wins: 0,
    unique_resources: 0,
    action_classes: {},
    confidence_bands: {},
    escalation_reasons: {},
    hotspots: [],
  }),
);

test("confidence_known=false renders no numeric gap — a failed lookup is not a measurement", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "unknown-1",
            title: "Unknown-confidence cluster",
            confidence_known: false,
            confidence_gap: 0,
            confidence_effective_n: 0,
            unlocks: 0,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("Unknown-confidence cluster")).toBeInTheDocument();
  // Never render "gap 0" (or any gap text) when the lookup is not known-good.
  expect(screen.queryByText(/more evidence to high confidence/)).not.toBeInTheDocument();
  expect(screen.queryByText(/advances \d+ similar decision/)).not.toBeInTheDocument();
});

// Caution is "some safety evidence is missing" (enrich.SafetyCaution): live
// packages, ALBs and roles land there, so the tier must not call them stale or
// possibly gone.
test("the Verify first tier says why in the classifier's terms", () => {
  expect(TIER_META.caution.sub).not.toMatch(/stale|possibly-gone/);
  expect(TIER_META.caution.sub).toMatch(/not proven safe/);
});

// The Needs action tab opens the live queue, so it counts the queue's
// proposals, not the all-time escalations logged on the trail.
test("the Needs action tab counts the queue it opens", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 9300, observed: 0, escalated: 9100, parked_for_approval: 12, quick_wins: 0, unique_resources: 0,
        action_classes: {}, confidence_bands: {}, escalation_reasons: {}, hotspots: [],
      }),
    ),
    http.get("/api/decisions", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/queue", () =>
      HttpResponse.json({ items: [item({ cluster_key: "a", finding_ids: ["f1"] }), item({ cluster_key: "b", title: "u", finding_ids: ["f2"] })] }),
    ),
  );

  renderApp("/decisions?tab=log");
  expect(await screen.findByRole("option", { name: "Needs action (2)" })).toBeInTheDocument();
  expect(screen.queryByRole("option", { name: /9,?1\d\d/ })).not.toBeInTheDocument();
});

// A queue whose scan was cut is a floor: the tab reads "N+", never a count
// that looks complete.
test("the Needs action count is a floor when the queue scan was cut", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/decisions", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/queue", () => HttpResponse.json({ items: [item({ cluster_key: "a", finding_ids: ["f1"] })], truncated: true })),
  );

  renderApp("/decisions?tab=log");
  expect(await screen.findByRole("option", { name: "Needs action (1+)" })).toBeInTheDocument();
});

// Decisions asks for the queue twice (the list with no class filter, and the
// unfiltered banner): both are the same request, so it is fetched once.
test("Decisions fetches the queue once on load", async () => {
  let calls = 0;
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/decisions", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/queue", () => {
      calls++;
      return HttpResponse.json({ items: [item({})] });
    }),
  );

  renderApp("/decisions?tab=log");
  expect(await screen.findByRole("option", { name: "Needs action (1)" })).toBeInTheDocument();
  expect(calls).toBe(1);
});

// A cluster's "findings →" opens exactly the findings it counts. The check-id
// text search it used also matched other sources' findings of the same CVE
// (12 findings on the card, 27 in the list). The link names the cluster by
// its key, so a cluster past any URL-sized id list is never widened.
test("a cluster's findings link opens exactly its findings by cluster key", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [item({ cluster_key: "CVE-2026-0001|remediate", title: "CVE cluster", check_id: "CVE-2026-0001", finding_ids: ["f1", "f2"], count: 2 })],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  const link = await screen.findByRole("link", { name: "findings →" });
  const search = new URLSearchParams(link.getAttribute("href")?.split("?")[1]);
  expect(search.get("cluster")).toBe("CVE-2026-0001|remediate");
  expect(search.get("ids")).toBeNull();
  expect(search.get("checks")).toBeNull();
  expect(search.get("q")).toBeNull();
  expect(search.get("view")).toBe("all");
});

test("a cold-start cluster says no outcome history yet instead of a bare insufficient band", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "cold-1",
            title: "Cold-start cluster",
            confidence_band: "insufficient",
            confidence_known: true,
            confidence_reason: "cold_start",
            confidence_gap: 3,
            confidence_effective_n: 0,
            unlocks: 0,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("insufficient · cold start (no outcome history yet)")).toBeInTheDocument();
});

// blast_radius is a MAX across a cluster's findings while blast_radius_known
// is an AND (govern's clusterQueue) — a cluster with one measured finding and
// one failed walk reads as a nonzero blast_radius with known=false. The card
// must still show the caveat, not just when blast_radius is exactly 0.
test("a nonzero blast_radius with blast_radius_known=false still shows the unmeasured caveat", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "partial-blast-1",
            title: "Partially-measured cluster",
            blast_radius: 12,
            blast_radius_known: false,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("Partially-measured cluster")).toBeInTheDocument();
  expect(screen.getByText(/blast radius: 12/)).toBeInTheDocument();
  expect(screen.getByText(/partially unmeasured/)).toBeInTheDocument();
});

// A cluster whose blast radius is a floor (a finding's walk holds an AWS role
// or user) reads "at least N", never a bare count.
test("a lower-bound blast radius reads as at least N", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "floor-blast-1",
            title: "Floored cluster",
            blast_radius: 1,
            blast_radius_known: true,
            blast_radius_lower_bound: true,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("Floored cluster")).toBeInTheDocument();
  expect(screen.getByText(/blast radius: at least 1/)).toBeInTheDocument();
});

test("shows the unlocks affordance and a meaningful confidence gap when known", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "known-1",
            title: "Known-confidence cluster",
            confidence_known: true,
            confidence_gap: 4,
            unlocks: 3,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("Known-confidence cluster")).toBeInTheDocument();
  expect(screen.getByText(/4 more evidence to high confidence/)).toBeInTheDocument();
  expect(screen.getByText(/unlocks 3/)).toBeInTheDocument();
  expect(screen.getByTitle(/approving this also advances 3 similar decisions/)).toBeInTheDocument();
});

test("a known confidence_gap of 0 (already sufficient) renders no gap text", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({
            cluster_key: "sufficient-1",
            title: "Sufficient-confidence cluster",
            confidence_known: true,
            confidence_gap: 0,
            unlocks: 0,
          }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  expect(await screen.findByText("Sufficient-confidence cluster")).toBeInTheDocument();
  expect(screen.queryByText(/more evidence to high confidence/)).not.toBeInTheDocument();
});

test("sorts by highest risk score by default", async () => {
  server.use(
    meHandler("admin"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({ cluster_key: "c1", title: "Low score first", worst_score: 10 }),
          item({ cluster_key: "c2", title: "High score second", worst_score: 99 }),
        ],
      }),
    ),
  );

  renderApp("/decisions");
  await openQueueTab();

  const tier = await screen.findByText("Handle with care");
  const section = tier.closest("div")!.parentElement!;
  const text = within(section).getByText("High score second").compareDocumentPosition(
    within(section).getByText("Low score first"),
  );
  // Default sort is Highest risk (worst_score desc), so 99 precedes 10 in the DOM.
  expect(text & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

// Home and Decisions both count the queue with queueVerdicts: a pattern group
// is one verdict, so verdicts never exceed proposals, and an empty queue is 0/0.
test("queueVerdicts counts a pattern group once and never exceeds proposals", () => {
  const q = (key: string, check: string) => ({ cluster_key: key, title: check, check_id: check, action_class: "rotate", safety_band: "review" }) as unknown as Parameters<typeof queueVerdicts>[0][number];
  expect(queueVerdicts([])).toEqual({ verdicts: 0, proposals: 0 });
  expect(queueVerdicts([q("a", "c1"), q("b", "c1"), q("c", "c2")])).toEqual({ verdicts: 2, proposals: 3 });
  const many = Array.from({ length: 10 }, (_, i) => q(`k${i}`, `c${i % 3}`));
  const got = queueVerdicts(many);
  expect(got.proposals).toBe(10);
  expect(got.verdicts).toBeLessThanOrEqual(got.proposals);
});

// The cases GET /api/queue/summary is tested against too (Go: govern
// TestSummarizeQueue_SharedCases). Home shows the server's count and links to
// this page, so both must group the same way.
test("queueVerdicts agrees with the server's queue summary on the shared cases", () => {
  expect(sharedVerdictCases.length).toBeGreaterThan(0);
  sharedVerdictCases.forEach((c, i) => {
    const items = c.items.map((it, j) => item({ ...it, cluster_key: `k${i}-${j}` }));
    expect(queueVerdicts(items), c.name).toEqual({ verdicts: c.verdicts, proposals: c.items.length });
  });
});

test("PatternGroupCard renders RiskScoreBandBadge and Ask AI button calling openChat", async () => {
  server.use(
    meHandler("viewer"),
    emptySummaryHandler,
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [
          item({ cluster_key: "p1", title: "IAM privilege escalation", check_id: "iam-privesc", action_class: "modify", worst_score: 85, worst_band: "page", count: 2, resources: 1, finding_ids: ["f1", "f2"] }),
          item({ cluster_key: "p2", title: "IAM privilege escalation", check_id: "iam-privesc", action_class: "modify", worst_score: 75, worst_band: "high", count: 3, resources: 2, finding_ids: ["f3", "f4"] }),
        ],
      }),
    ),
  );

  const spy = vi.fn();
  window.addEventListener("graph:chat-open", spy);

  renderApp("/decisions");
  await openQueueTab();

  // Pattern group badge shows max score across group: 85 · PAGE
  expect(await screen.findByText("85 · PAGE")).toBeInTheDocument();
  expect(screen.getByText("2× same pattern")).toBeInTheDocument();

  // Ask AI button
  const askBtn = screen.getByRole("button", { name: "Ask AI" });
  fireEvent.click(askBtn);

  expect(spy).toHaveBeenCalled();
  const detail = (spy.mock.calls[0][0] as CustomEvent).detail;
  expect(detail.context).toContain("pattern:iam-privesc::modify");
  expect(detail.message).toContain("Review this decision cluster and tell me whether I should approve, accept risk, or suppress it.");
  expect(detail.message).toContain("worst score: 85 (PAGE)");
  expect(detail.message).toContain("findings: 5");

  window.removeEventListener("graph:chat-open", spy);
});
