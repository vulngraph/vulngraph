import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const decision = {
  id: "d1",
  ts: "2026-06-14T00:00:00Z",
  actor: "agent",
  action: "decision",
  target_type: "finding",
  target_id: "f1",
  target_title: "SSH brute force",
  target_resource: "arn:aws:ec2::1:instance/i-1",
  details: JSON.stringify({
    action_class: "isolate",
    summary: "cut the host off",
    confidence_band: "high",
    blast_radius: 7,
    cove_concerns: ["destructive action on a production asset"],
    outcome: "escalated",
  }),
};

test("renders decision detail from the audit JSON and expands concerns", async () => {
  server.use(meHandler("viewer"), http.get("/api/decisions", () => HttpResponse.json({ items: [decision], next_cursor: "" })));

  renderApp("/decisions");

  // Decisions now renders glass cards instead of a table. The plan summary,
  // action class, confidence band, and outcome are all shown on the card.
  // "Isolate" also appears as an action-class filter pill, so wait for that
  // to render (proves the page loaded) then assert at least one match exists.
  await screen.findByText("high");
  expect(screen.getAllByText("Isolate").length).toBeGreaterThan(0);
  expect(screen.getByText("high")).toBeInTheDocument();

  // "escalated" appears as both a filter button and an outcome badge on the card;
  // use getAllByText and assert at least one match exists.
  expect(screen.getAllByText("Escalated").length).toBeGreaterThan(0);

  // Summary is shown prominently — visible without any interaction.
  expect(screen.getByText("cut the host off")).toBeInTheDocument();

  // The target title links to the finding detail.
  const link = screen.getByRole("link", { name: "SSH brute force" });
  expect(link).toHaveAttribute("href", "/investigate/findings/f1");

  // Clicking "Review →" opens the DecisionDetailPanel slide-in.
  // Use exact text match to avoid the "escalated — review & approve →" banner button.
  const reviewBtn = screen.getByRole("button", { name: /^review →$/i });
  fireEvent.click(reviewBtn);

  // CoVe concerns are always visible (no toggle) — check directly.
  expect(await screen.findByText(/destructive action on a production asset/)).toBeInTheDocument();
});

// decisionsFixture has one decision per outcome/action_class combo exercised
// by the filter tests below — enough spread that a filter which does nothing
// (or filters the wrong axis) is distinguishable from one that works.
const decisionsFixture = [
  {
    id: "esc-remediate",
    ts: "2026-06-14T00:00:03Z",
    actor: "agent",
    action: "decision",
    target_type: "finding",
    target_id: "f-esc",
    target_title: "Escalated remediate",
    details: JSON.stringify({ action_class: "remediate", outcome: "escalated", safety_band: "caution" }),
  },
  {
    id: "parked-isolate",
    ts: "2026-06-14T00:00:02Z",
    actor: "agent",
    action: "decision",
    target_type: "finding",
    target_id: "f-parked",
    target_title: "Parked isolate",
    details: JSON.stringify({ action_class: "isolate", outcome: "parked_for_approval", safety_band: "risky" }),
  },
  {
    id: "parked-remediate-safe",
    ts: "2026-06-14T00:00:01Z",
    actor: "agent",
    action: "decision",
    target_type: "finding",
    target_id: "f-parked-safe",
    target_title: "Parked safe remediate",
    details: JSON.stringify({ action_class: "remediate", outcome: "parked_for_approval", safety_band: "safe" }),
  },
];

// decisionsHandler mimics the backend's outcome/action_class filtering (the
// same predicates as internal/app/respond/repo.go's selectDecisions) over the
// fixture above, so a test asserting "clicking a filter narrows the visible
// rows" is exercising real query-param plumbing end to end, not a client-side
// fold that would pass even if the frontend never sent the params.
function decisionsHandler() {
  return http.get("/api/decisions", ({ request }) => {
    const url = new URL(request.url);
    const outcome = url.searchParams.get("outcome");
    const actionClass = url.searchParams.get("action_class");
    let items = decisionsFixture;
    if (outcome === "needs_action") {
      items = items.filter((d) => {
        const o = JSON.parse(d.details).outcome;
        return o === "escalated" || o === "parked_for_approval";
      });
    } else if (outcome === "safe_to_fix") {
      items = items.filter((d) => {
        const detail = JSON.parse(d.details);
        return detail.safety_band === "safe" && detail.action_class !== "observe" && detail.outcome !== "suppressed_by_verdict";
      });
    } else if (outcome) {
      items = items.filter((d) => JSON.parse(d.details).outcome === outcome);
    }
    if (actionClass) {
      items = items.filter((d) => JSON.parse(d.details).action_class === actionClass);
    }
    return HttpResponse.json({ items, next_cursor: "" });
  });
}

test("outcome filter narrows the list via the outcome query param, not client-side folding", async () => {
  server.use(meHandler("viewer"), decisionsHandler());

  renderApp("/decisions");

  // Unfiltered: all three fixture rows render.
  await screen.findByText("Escalated remediate");
  expect(screen.getByText("Parked isolate")).toBeInTheDocument();
  expect(screen.getByText("Parked safe remediate")).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "escalated" } });

  await screen.findByText("Escalated remediate");
  await waitFor(() => expect(screen.queryByText("Parked isolate")).not.toBeInTheDocument());
  expect(screen.queryByText("Parked safe remediate")).not.toBeInTheDocument();
});

test("action-class filter narrows the list via the action_class query param", async () => {
  // Action-class pills only render for classes with a non-zero summary count,
  // so mock a summary matching the fixture's classes.
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 3,
        observed: 0,
        escalated: 1,
        parked_for_approval: 1,
        quick_wins: 1,
        unique_resources: 3,
        action_classes: { remediate: 2, isolate: 1 },
        confidence_bands: {},
        suppressed_by_verdict: 0,
        escalation_reasons: {},
        hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  await screen.findByText("Escalated remediate");
  expect(screen.getByText("Parked isolate")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Isolate 1/ }));

  await screen.findByText("Parked isolate");
  expect(screen.queryByText("Escalated remediate")).not.toBeInTheDocument();
  expect(screen.queryByText("Parked safe remediate")).not.toBeInTheDocument();
});

test("needs_action and safe_to_fix map to the backend's derived filter values", async () => {
  server.use(meHandler("viewer"), decisionsHandler());

  renderApp("/decisions");
  await screen.findByText("Escalated remediate");

  // needs_action switches the page to the live queue tab (not the audit
  // trail), so assert safe_to_fix instead, which stays on the trail view and
  // exercises the derived-value mapping end to end.
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "safe_to_fix" } });

  await screen.findByText("Parked safe remediate");
  expect(screen.queryByText("Escalated remediate")).not.toBeInTheDocument();
  expect(screen.queryByText("Parked isolate")).not.toBeInTheDocument();
});

test("splits the escalation-reasons banner honestly and renders an unknown reason key gracefully", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/decisions", () => HttpResponse.json({ items: [decision], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 20,
        observed: 0,
        escalated: 20,
        parked_for_approval: 0,
        quick_wins: 0,
        unique_resources: 5,
        action_classes: {},
        confidence_bands: {},
        suppressed_by_verdict: 2,
        escalation_reasons: {
          policy_blocked: 6,
          insufficient_confidence: 9,
          verification_concern: 3,
          pattern_denied: 2,
          some_future_reason: 1,
        },
        hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  // Policy-blocked decisions (destructive, gate-escalated) must read as
  // its own distinct reason, not folded into "needs more evidence".
  expect(await screen.findByText(/6 destructive, low confidence/)).toBeInTheDocument();
  expect(screen.getByText(/9 need more evidence/)).toBeInTheDocument();
  expect(screen.getByText(/3 failed verification/)).toBeInTheDocument();
  // An unrecognized key still renders (humanized), never silently dropped.
  expect(screen.getByText(/1 some future reason/)).toBeInTheDocument();

  // pattern_denied rides on suppressed_by_verdict decisions, which are the
  // OPPOSITE of "needs a human" — a human already ruled. It must not appear in
  // the escalation-reason list, and its own count reads as answered.
  expect(screen.queryByText(/pattern denied/)).not.toBeInTheDocument();
  expect(screen.getByText(/2 already answered/)).toBeInTheDocument();

  // When the reasons cover only part of the trail, the banner says how much
  // instead of implying a full breakdown of all 20 escalations: 6 + 9 + 3 + 1 = 19.
  expect(screen.getByText(/why \(19 of 20\):/)).toBeInTheDocument();

  // The old blanket message must be gone.
  expect(screen.queryByText(/Most escalations:/)).not.toBeInTheDocument();
});

test("a cold start is labelled as one on the card and in the banner, not as a bare insufficient band", async () => {
  const coldStart = {
    ...decision,
    confidence_reason: "cold_start",
    details: JSON.stringify({ action_class: "modify", summary: "trim the role", confidence_band: "insufficient", sample_count: 0, outcome: "escalated" }),
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/decisions", () => HttpResponse.json({ items: [coldStart], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 258,
        observed: 0,
        escalated: 258,
        parked_for_approval: 0,
        quick_wins: 0,
        unique_resources: 40,
        action_classes: {},
        confidence_bands: { insufficient: 258 },
        suppressed_by_verdict: 0,
        escalation_reasons: { insufficient_confidence: 258 },
        confidence_reasons: { cold_start: 258 },
        cold_start_escalations: 258,
        hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  expect(await screen.findByText("insufficient · cold start (no outcome history yet)")).toBeInTheDocument();
  expect(screen.getByText(/258 need more evidence \(258 cold start \(no outcome history yet\)\)/)).toBeInTheDocument();
});

test("a failed queue shows an error, not 'No decisions waiting'", async () => {
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/queue", () => HttpResponse.json({ detail: "boom" }, { status: 500 })),
  );
  renderApp("/decisions");
  await screen.findByText("Escalated remediate");
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "needs_action" } });

  expect(await screen.findByText(/Could not load the decision queue/)).toBeInTheDocument();
  expect(screen.queryByText(/No decisions waiting for action/)).not.toBeInTheDocument();
});

// The banner said "1258 escalated — review & approve" while Home said "572
// verdicts await you": the first counts the decision trail (every decision
// ever logged), the second the open queue. The call to action now carries the
// queue count Home shows, and the trail counts read as history.
test("the banner's call to action counts the queue; trail counts read as all-time", async () => {
  const q = (key: string, check: string) => ({
    cluster_key: key, title: check, check_id: check, action_class: "rotate", summary: "", outcome: "escalated",
    confidence_band: "low", worst_score: 50, worst_band: "high", blast_radius: 1, blast_radius_known: true,
    cove_concerns: [], safety_band: "review", unused_count: 0, count: 1, resources: [], finding_ids: [key],
    confidence_reason: "unknown",
  });
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/queue", () => HttpResponse.json({ items: [q("a", "c1"), q("b", "c1"), q("c", "c2")] })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 2000, observed: 0, escalated: 1258, parked_for_approval: 30, quick_wins: 0, unique_resources: 3,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  expect(await screen.findByRole("button", { name: /2 verdicts await you, covering 3 proposals — review & approve/ })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /1,258 escalations logged, all time/ })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /30 parked for approval, all time/ })).toBeInTheDocument();
  expect(screen.queryByText(/1258 escalated — review/)).not.toBeInTheDocument();
});

// The banner read "598 verdicts await you, covering 616 proposals" from a
// queue built from 1,000 of 3,604 pending decisions, while Home said "at
// least". A cut scan counts a floor, never an exact number.
test("the banner's queue count is a floor when the queue scan was cut", async () => {
  const q = (key: string, check: string) => ({
    cluster_key: key, title: check, check_id: check, action_class: "rotate", summary: "", outcome: "escalated",
    confidence_band: "low", worst_score: 50, worst_band: "high", blast_radius: 1, blast_radius_known: true,
    cove_concerns: [], safety_band: "review", unused_count: 0, count: 1, resources: [], finding_ids: [key],
    confidence_reason: "unknown",
  });
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/queue", () =>
      HttpResponse.json({
        items: [q("a", "c1"), q("b", "c1"), q("c", "c2")], total: 3, truncated: true,
        decisions_total: 3604, decisions_read: 1000,
      }),
    ),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 2000, observed: 0, escalated: 1258, parked_for_approval: 0, quick_wins: 0, unique_resources: 3,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  expect(
    await screen.findByRole("button", { name: /At least 2 verdicts await you, covering at least 3 proposals/ }),
  ).toBeInTheDocument();
});

// A failed queue read is said, never an absent call to action that reads as
// "nothing waits"; the button opens the unfiltered queue it counts.
test("the banner says when the queue could not be read", async () => {
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/queue", () => HttpResponse.json({ detail: "boom" }, { status: 500 })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 2, observed: 0, escalated: 2, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");

  expect(await screen.findByText(/Could not load the verdict queue/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /verdicts? awaits? you/ })).not.toBeInTheDocument();
});

// The queue is built from a capped scan of the pending decisions. When the
// scan read fewer than exist, the page says so instead of presenting the
// clusters it holds as the whole queue.
test("a truncated queue says how many pending decisions it was built from", async () => {
  server.use(
    meHandler("viewer"),
    decisionsHandler(),
    http.get("/api/queue", () =>
      HttpResponse.json({ items: [], total: 0, truncated: true, decisions_total: 1722, decisions_read: 1000 }),
    ),
  );
  renderApp("/decisions");
  await screen.findByText("Escalated remediate");
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "needs_action" } });

  expect(await screen.findByText(/built from 1,000 of\s+1,722 pending decisions/)).toBeInTheDocument();
  expect(screen.getByText(/No decisions waiting for action in this scanned window; others may still be waiting/)).toBeInTheDocument();
  expect(screen.queryByText(/Nothing runs without an approval/)).not.toBeInTheDocument();
});

test("scans subsequent queue windows, goes back, and resets the cursor when the action class changes", async () => {
  const requests: { cls: string | null; cursor: string | null }[] = [];
  const item = {
    cluster_key: "later", title: "Later pending decision", check_id: "later", action_class: "remediate", summary: "", outcome: "escalated",
    confidence_band: "low", worst_score: 50, worst_band: "high", blast_radius: 1, blast_radius_known: true,
    cove_concerns: [], safety_band: "review", unused_count: 0, count: 1, resources: [], finding_ids: ["later"], confidence_reason: "unknown",
  };
  server.use(
    meHandler("viewer"), decisionsHandler(),
    http.get("/api/decisions/summary", () => HttpResponse.json({
      total: 3, observed: 0, escalated: 3, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
      action_classes: { remediate: 3 }, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
    })),
    http.get("/api/queue", ({ request }) => {
      const params = new URL(request.url).searchParams;
      const cls = params.get("action_class");
      const cursor = params.get("scan_cursor");
      requests.push({ cls, cursor });
      if (cls && cursor) return HttpResponse.json({ detail: "wrong cursor" }, { status: 400 });
      if (cls) return HttpResponse.json({ items: [], total: 0, truncated: false, decisions_total: 0, decisions_read: 0 });
      if (cursor === "first +/") return HttpResponse.json({ items: [item], total: 1, truncated: true, decisions_total: 3, decisions_read: 1, next_scan_cursor: "second" });
      if (cursor === "second") return HttpResponse.json({ items: [], total: 0, truncated: true, decisions_total: 3, decisions_read: 1 });
      return HttpResponse.json({ items: [], total: 0, truncated: true, decisions_total: 3, decisions_read: 1, next_scan_cursor: "first +/" });
    }),
  );
  renderApp("/decisions");
  await screen.findByText("Escalated remediate");
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "needs_action" } });
  expect(await screen.findByText(/others may still be waiting/)).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Next scan window" }));
  expect(await screen.findByText("Later pending decision")).toBeInTheDocument();
  expect(requests).toContainEqual({ cls: null, cursor: "first +/" });
  fireEvent.click(screen.getByRole("button", { name: "Next scan window" }));
  expect(await screen.findByText(/others may still be waiting/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Next scan window" })).not.toBeInTheDocument();
  expect(requests).toContainEqual({ cls: null, cursor: "second" });
  fireEvent.click(screen.getByRole("button", { name: "Previous scan window" }));
  expect(await screen.findByText("Later pending decision")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Remediate 3/ }));
  expect(await screen.findByText(/No decisions waiting for action\. Nothing runs/)).toBeInTheDocument();
  expect(requests).toContainEqual({ cls: "remediate", cursor: null });
  expect(requests).not.toContainEqual({ cls: "remediate", cursor: "first +/" });
  expect(screen.queryByRole("button", { name: "Previous scan window" })).not.toBeInTheDocument();
});

test("a filtered scan keeps its action class with its cursor and can return after a failed read", async () => {
  const requests: { cls: string | null; cursor: string | null }[] = [];
  server.use(
    meHandler("viewer"), decisionsHandler(),
    http.get("/api/decisions/summary", () => HttpResponse.json({
      total: 3, observed: 0, escalated: 3, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
      action_classes: { remediate: 3 }, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
    })),
    http.get("/api/queue", ({ request }) => {
      const params = new URL(request.url).searchParams;
      const cls = params.get("action_class");
      const cursor = params.get("scan_cursor");
      requests.push({ cls, cursor });
      if (cursor) return HttpResponse.json({ detail: "boom" }, { status: 500 });
      return HttpResponse.json({ items: [], total: 0, truncated: true, decisions_total: 3, decisions_read: 1, next_scan_cursor: cls ? "filtered" : "unfiltered" });
    }),
  );
  renderApp("/decisions");
  await screen.findByText("Escalated remediate");
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "needs_action" } });
  fireEvent.click(await screen.findByRole("button", { name: /Remediate 3/ }));
  await waitFor(() => expect(requests).toContainEqual({ cls: "remediate", cursor: null }));
  fireEvent.click(await screen.findByRole("button", { name: "Next scan window" }));
  expect(await screen.findByText(/Could not load the decision queue/)).toBeInTheDocument();
  expect(requests).toContainEqual({ cls: "remediate", cursor: "filtered" });
  expect(screen.queryByText(/No decisions waiting for action\. Nothing runs/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Previous scan window" }));
  expect(await screen.findByText(/others may still be waiting/)).toBeInTheDocument();
});

// At 390 px a long resource id beside the title widened the page to 571 px:
// the row wraps, and the id truncates instead of holding its full width.
test("a repeated-escalation row wraps and truncates its resource id", async () => {
  const arn = "arn:aws:iam::123456789012:role/a-very-long-role-name-that-does-not-fit-on-a-phone";
  server.use(
    meHandler("viewer"),
    http.get("/api/decisions", () => HttpResponse.json({ items: [decision], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 2, observed: 0, escalated: 2, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {},
        hotspots: [{ target_id: "f9", target_title: "Role can escalate", target_resource: arn, count: 2, latest: "2026-06-14T00:00:00Z" }],
      }),
    ),
  );

  renderApp("/decisions");

  const id = await screen.findByTitle(arn);
  expect(id).toHaveClass("truncate", "min-w-0");
  expect(id).not.toHaveClass("shrink-0");
  expect(id.parentElement).toHaveClass("flex-wrap");
});

// A filter that matches nothing says so; "No agent decisions yet" beside a
// trail of thousands read as an empty trail.
test("a filter with no matches says no decisions match, not that there are none", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/decisions", ({ request }) => {
      const outcome = new URL(request.url).searchParams.get("outcome");
      if (outcome) return HttpResponse.json({ items: [], next_cursor: "" });
      return HttpResponse.json({
        items: [{ id: "d1", ts: "2026-06-01T00:00:00Z", actor: "agent", action: "decision", target_type: "finding", target_id: "f1", details: { outcome: "escalated", action_class: "remediate", plan: "Escalated remediate" } }],
        next_cursor: "",
      });
    }),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 3323, observed: 0, escalated: 3323, parked_for_approval: 0, quick_wins: 0, unique_resources: 10,
        action_classes: { remediate: 3323 }, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {}, hotspots: [],
      }),
    ),
  );

  renderApp("/decisions");
  fireEvent.change(await screen.findByLabelText("Show:"), { target: { value: "parked_for_approval" } });

  expect(await screen.findByText("No decisions match this filter.")).toBeInTheDocument();
  // Parked decisions are not the verdict queue: the empty state must not say
  // nothing is waiting while the banner counts verdicts that await a person.
  expect(screen.getByText(/3,323 decisions are on the trail; none of them is parked for approval/)).toBeInTheDocument();
  expect(screen.queryByText(/waiting for approval/)).not.toBeInTheDocument();
  expect(screen.getByText(/escalated verdicts waiting for a person are under/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Needs action" })).toBeInTheDocument();
  expect(screen.queryByText("No agent decisions yet.")).not.toBeInTheDocument();

  // Switching to the queue and back preserves the selected action class.
  fireEvent.click(screen.getByRole("button", { name: /Remediate/ }));
  expect(await screen.findByText(/none of them is parked for approval and a remediate proposal/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Needs action" }));
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "parked_for_approval" } });
  expect(await screen.findByText(/none of them is parked for approval and a remediate proposal/)).toBeInTheDocument();
});

// The Must-fix tab is a pre-filtered worklist that may not hold the
// escalated finding, so the link opens All with the search applied.
test("a repeated-escalation row's findings link opens the All view", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/decisions", () => HttpResponse.json({ items: [decision], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 2, observed: 0, escalated: 2, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {},
        hotspots: [{ target_id: "f9", target_title: "Role can escalate", target_resource: "arn:aws:iam::111111111111:role/r", count: 2, latest: "2026-06-14T00:00:00Z" }],
      }),
    ),
  );

  renderApp("/decisions");

  const link = await screen.findByRole("link", { name: "findings →" });
  const search = new URLSearchParams(link.getAttribute("href")?.split("?")[1]);
  expect(search.get("view")).toBe("all");
  // Exactly the escalated finding, not a title search that matches every
  // finding sharing the title.
  expect(search.get("ids")).toBe("f9");
  expect(search.get("q")).toBeNull();
});

// A trail row offers a verdict only while it is the finding's pending plan
// (the server sets plan_digest then); a historic row says so and points at
// the queue instead, and an approval refused because the plan changed links
// there too.
test("only the current pending row offers a verdict, and a changed plan links to the queue", async () => {
  const row = (id: string, digest?: string) => ({
    id,
    ts: "2026-06-14T00:00:03Z",
    actor: "agent",
    action: "decision",
    target_type: "finding",
    target_id: "f-" + id,
    target_title: "Public bucket " + id,
    confidence_reason: "measured",
    details: JSON.stringify({ action_class: "remediate", outcome: "parked_for_approval", summary: "block public access " + id }),
    ...(digest ? { plan_digest: digest } : {}),
  });
  server.use(
    meHandler("admin"),
    http.get("/api/decisions", () => HttpResponse.json({ items: [row("current", "d-current"), row("historic")], next_cursor: "" })),
    http.post("/api/queue/resolve", () => HttpResponse.json({ detail: "the plan changed" }, { status: 409 })),
  );
  renderApp("/decisions");

  const reviews = await screen.findAllByRole("button", { name: /^review →$/i });
  fireEvent.click(reviews[1]);
  expect(await screen.findByTestId("historic-decision")).toHaveTextContent("not the plan pending now");
  expect(screen.queryByRole("button", { name: /Approve fix/ })).not.toBeInTheDocument();

  fireEvent.click(reviews[0]);
  fireEvent.click(await screen.findByRole("button", { name: /Approve fix/ }));
  const alert = (await screen.findByText(/The plan changed since this row was logged/)).closest("p") as HTMLElement;
  expect(within(alert).getByRole("link", { name: /Review the current plan in the queue/ })).toBeInTheDocument();
});

test("queue tab is in the URL, keeps log filters and counts pending agent proposals as a floor", async () => {
  server.use(
    meHandler("viewer"), decisionsHandler(),
    http.get("/api/agent/proposals", () => HttpResponse.json({ items: [{ id: "p1", status: "pending", params: {}, reviews: [] }], truncated: true })),
  );
  const { router } = renderApp("/decisions");
  await screen.findByText("Escalated remediate");
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "escalated" } });
  await waitFor(() => expect(screen.queryByText("Parked isolate")).not.toBeInTheDocument());
  const tab = screen.getByRole("tab", { name: /Approval Queue/ });
  await waitFor(() => expect(tab).toHaveTextContent("1+"));
  fireEvent.click(tab);
  await waitFor(() => expect(router.state.location.search).toMatchObject({ tab: "queue" }));
  fireEvent.click(screen.getByRole("tab", { name: /Decision Log/ }));
  await waitFor(() => expect(router.state.location.search).toMatchObject({ tab: "log" }));
  expect(screen.getByLabelText("Show:")).toHaveValue("escalated");
});
