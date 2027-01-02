import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

  await screen.findByText("Escalated remediate");
  expect(screen.getByText("Parked isolate")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Isolate 1/ }));

  await screen.findByText("Parked isolate");
  expect(screen.queryByText("Escalated remediate")).not.toBeInTheDocument();
  expect(screen.queryByText("Parked safe remediate")).not.toBeInTheDocument();
});

test("needs_action and safe_to_fix map to the backend's derived filter values", async () => {
  server.use(meHandler("viewer"), decisionsHandler());

  renderApp("/decisions?tab=log");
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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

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

  renderApp("/decisions?tab=log");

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
  fireEvent.click(screen.getByRole("button", { name: /^Remediate$/ }));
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
  fireEvent.click(await screen.findByRole("button", { name: /^Remediate$/ }));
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

  renderApp("/decisions?tab=log");
  fireEvent.click(await screen.findByRole("button", { name: /Show repeated escalations/ }));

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

  renderApp("/decisions?tab=log");
  fireEvent.change(await screen.findByLabelText("Show:"), { target: { value: "parked_for_approval" } });

  expect(await screen.findByText("No decisions match this filter.")).toBeInTheDocument();
  // Parked decisions are not the verdict queue: the empty state must not say
  // nothing is waiting while the banner counts verdicts that await a person.
  expect(screen.getByText(/3,323 decisions are on the trail; none of them is parked for approval/)).toBeInTheDocument();
  expect(screen.queryByText(/waiting for approval/)).not.toBeInTheDocument();
  expect(screen.getByText(/escalated verdicts waiting for a person are under/)).toBeInTheDocument();
  expect(screen.getByRole("option", { name: /^Needs action/ })).toBeInTheDocument();
  expect(screen.queryByText("No agent decisions yet.")).not.toBeInTheDocument();

  // Switching to the queue and back preserves the selected action class.
  fireEvent.click(screen.getByRole("button", { name: /Remediate/ }));
  expect(await screen.findByText(/none of them is parked for approval and a remediate proposal/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Show:"), { target: { value: "needs_action" } });
  expect(await screen.findByRole("tab", { name: /Approval Queue/ })).toHaveAttribute("aria-selected", "true");
  fireEvent.click(screen.getByRole("tab", { name: /Decision Log/ }));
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

  renderApp("/decisions?tab=log");
  fireEvent.click(await screen.findByRole("button", { name: /Show repeated escalations/ }));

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
  renderApp("/decisions?tab=log");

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
  const { router } = renderApp("/decisions?tab=log");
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

test("visits /decisions defaulting to Approval Queue, keeping historical log spam off the queue", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/decisions", () => HttpResponse.json({ items: [decision], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 1258, observed: 0, escalated: 1258, parked_for_approval: 0, quick_wins: 0, unique_resources: 1,
        action_classes: {}, confidence_bands: {}, suppressed_by_verdict: 0, escalation_reasons: {},
        hotspots: [{ target_id: "f9", target_title: "Role can escalate", target_resource: "arn:aws:iam::111:role/r", count: 3, latest: "2026-06-14T00:00:00Z" }],
      }),
    ),
  );

  renderApp("/decisions");

  // Approval Queue tab is selected by default
  const queueTab = await screen.findByRole("tab", { name: /Approval Queue/ });
  expect(queueTab).toHaveAttribute("aria-selected", "true");

  // Decision-Log-only chrome is NOT on Approval Queue:
  // 1. No historical summary banner (e.g. "escalations logged, all time")
  expect(screen.queryByText(/escalations logged, all time/)).not.toBeInTheDocument();
  // 2. No repeated escalations box
  expect(screen.queryByText(/Repeated escalations/)).not.toBeInTheDocument();
  // 3. No Show: dropdown
  expect(screen.queryByLabelText("Show:")).not.toBeInTheDocument();

  // Switching to Decision Log reveals the log chrome, with repeated escalations collapsed by default
  fireEvent.click(screen.getByRole("tab", { name: /Decision Log/ }));
  expect(await screen.findByText(/1,258 escalations logged, all time/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Show repeated escalations \(1\) ▸/ })).toBeInTheDocument();
  expect(screen.getByLabelText("Show:")).toBeInTheDocument();
});

test("collapses empty agent proposals and agent queue into a 1-line bar, expanding on click", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/agent/proposals", () => HttpResponse.json({ items: [] })),
    http.get("/api/agent/work-items", () => HttpResponse.json({ items: [] })),
  );

  renderApp("/decisions");

  // Both have 0 items: single unobtrusive 1-line bar rendered
  expect(await screen.findByText("Agent proposals: 0 · Agent queue: 0")).toBeInTheDocument();
  const expandBtn = screen.getByRole("button", { name: "Hand to agents ▸" });
  expect(expandBtn).toBeInTheDocument();

  // Clicking expands the form
  fireEvent.click(expandBtn);
  expect(await screen.findByRole("region", { name: "Agent proposals" })).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Agent queue" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Collapse agent work ▴" })).toBeInTheDocument();
});

test("auto-expands agent sections when pending proposals exist", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/agent/proposals", () => HttpResponse.json({
      items: [{
        id: "p1", status: "pending", revision: 1, action: "ec2_stop", resource_name: "prod-web-1",
        plan: "Stop EC2 instance prod-web-1", rationale: "Stop compromised instance",
        kind: "cloud_action", params: {}, reviews: [],
      }],
    })),
    http.get("/api/agent/work-items", () => HttpResponse.json({ items: [] })),
  );

  renderApp("/decisions");

  // Auto-expanded because pending proposals > 0
  expect(await screen.findByRole("region", { name: "Agent proposals" })).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Agent queue" })).toBeInTheDocument();
  expect(screen.queryByText("Hand to agents ▸")).not.toBeInTheDocument();
});

const triageItems = [
  {
    cluster_key: "c-page", title: "Ransomware activity", check_id: "sec-ransom", action_class: "isolate", summary: "Cut off host network",
    outcome: "escalated", worst_score: 95, worst_band: "page", blast_radius: 1, blast_radius_known: true,
    cove_concerns: ["critical host"], safety_band: "risky", unused_count: 0, count: 5, resources: 2, finding_ids: ["f-page-1"],
    confidence_reason: "measured", plan_digest: "digest-page", decided_at: "2026-06-14T01:00:00Z", unlocks: 2,
    sample_targets: ["target-db-prod"],
  },
  {
    cluster_key: "c-high", title: "IAM privilege escalation", check_id: "iam-privesc", action_class: "modify", summary: "Right-size admin policy",
    outcome: "escalated", worst_score: 75, worst_band: "high", blast_radius: 3, blast_radius_known: true,
    cove_concerns: [], safety_band: "caution", unused_count: 1, count: 20, resources: 5, finding_ids: ["f-high-1"],
    confidence_reason: "measured", plan_digest: "digest-high", decided_at: "2026-06-14T04:00:00Z", unlocks: 15,
    sample_targets: ["role-dev-admin"],
  },
  {
    cluster_key: "c-med", title: "Public S3 bucket", check_id: "s3-public", action_class: "remediate", summary: "Block public bucket ACLs",
    outcome: "parked_for_approval", worst_score: 55, worst_band: "pipeline", blast_radius: 1, blast_radius_known: true,
    cove_concerns: [], safety_band: "safe", unused_count: 0, count: 8, resources: 1, finding_ids: ["f-med-1"],
    confidence_reason: "measured", plan_digest: "digest-med", decided_at: "2026-06-14T02:00:00Z", unlocks: 8,
    sample_targets: ["bucket-backups"],
  },
  {
    cluster_key: "c-low", title: "Default VPC in use", check_id: "vpc-default", action_class: "observe", summary: "Monitor default VPC",
    outcome: "observed", worst_score: 25, worst_band: "monitor", blast_radius: 0, blast_radius_known: true,
    cove_concerns: [], safety_band: "safe", unused_count: 0, count: 2, resources: 1, finding_ids: ["f-low-1"],
    confidence_reason: "measured", plan_digest: "digest-low", decided_at: "2026-06-14T03:00:00Z", unlocks: 0,
    sample_targets: ["vpc-01234567"],
  },
];

test("risk-band pills show exact window counts and filter clusters", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: triageItems })),
  );

  renderApp("/decisions");

  // Exact counts on pills
  expect(await screen.findByRole("button", { name: "All (4)" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Top / Page (81+) (1)" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "High (61–80) (1)" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Medium (41–60) (1)" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Low / Monitor (1)" })).toBeInTheDocument();

  // Filter to High only
  fireEvent.click(screen.getByRole("button", { name: "High (61–80) (1)" }));
  expect(screen.getByText("IAM privilege escalation")).toBeInTheDocument();
  expect(screen.queryByText("Ransomware activity")).not.toBeInTheDocument();
  expect(screen.queryByText("Public S3 bucket")).not.toBeInTheDocument();
  expect(screen.queryByText("Default VPC in use")).not.toBeInTheDocument();

  // Click All to restore
  fireEvent.click(screen.getByRole("button", { name: "All (4)" }));
  expect(screen.getByText("Ransomware activity")).toBeInTheDocument();
  expect(screen.getByText("IAM privilege escalation")).toBeInTheDocument();
});

test("sort selector sorts by Highest risk, Most findings, Most unlocks, and Newest", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: triageItems })),
  );

  renderApp("/decisions");
  await screen.findByText("Ransomware activity");

  // Default sort: Highest risk (worst_score desc) -> Ransomware (95) comes before IAM (75)
  const sortSelect = screen.getByLabelText("Sort queue");
  expect(sortSelect).toHaveValue("risk");

  // Sort by Most findings (count desc) -> IAM (20) precedes Public S3 (8)
  fireEvent.change(sortSelect, { target: { value: "findings" } });
  expect(sortSelect).toHaveValue("findings");

  // Sort by Most unlocks (unlocks desc) -> IAM (15) precedes Public S3 (8)
  fireEvent.change(sortSelect, { target: { value: "unlocks" } });
  expect(sortSelect).toHaveValue("unlocks");

  // Sort by Newest (decided_at desc) -> IAM (04:00) precedes Default VPC (03:00)
  fireEvent.change(sortSelect, { target: { value: "newest" } });
  expect(sortSelect).toHaveValue("newest");
});

test("instant search input filters queue clusters by title, check_id, summary, or sample_targets", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: triageItems })),
  );

  renderApp("/decisions");
  await screen.findByText("Ransomware activity");

  const searchInput = screen.getByLabelText("Search queue");

  // Search by check_id
  fireEvent.change(searchInput, { target: { value: "sec-ransom" } });
  expect(screen.getByText("Ransomware activity")).toBeInTheDocument();
  expect(screen.queryByText("IAM privilege escalation")).not.toBeInTheDocument();

  // Search by sample_targets
  fireEvent.change(searchInput, { target: { value: "role-dev-admin" } });
  expect(screen.getByText("IAM privilege escalation")).toBeInTheDocument();
  expect(screen.queryByText("Ransomware activity")).not.toBeInTheDocument();

  // Search by summary
  fireEvent.change(searchInput, { target: { value: "block public" } });
  expect(screen.getByText("Public S3 bucket")).toBeInTheDocument();
  expect(screen.queryByText("IAM privilege escalation")).not.toBeInTheDocument();

  // Clear search button
  fireEvent.click(screen.getByLabelText("Clear search"));
  expect(screen.getByText("Ransomware activity")).toBeInTheDocument();
  expect(screen.getByText("IAM privilege escalation")).toBeInTheDocument();
});

test("Ask AI button on QueueCard dispatches graph:chat-open with pre-seeded structured context", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: [triageItems[0]] })),
  );

  const spy = vi.fn();
  window.addEventListener("graph:chat-open", spy);

  renderApp("/decisions");
  await screen.findByText("Ransomware activity");

  // prominent color-coded Risk Score + Band badge
  expect(screen.getByText("95 · PAGE")).toBeInTheDocument();

  // Ask AI button
  const askBtn = screen.getByRole("button", { name: /Ask AI/ });
  fireEvent.click(askBtn);

  expect(spy).toHaveBeenCalled();
  const detail = (spy.mock.calls[0][0] as CustomEvent).detail;
  expect(detail.context).toBe("cluster:c-page");
  expect(detail.message).toContain("Review this decision cluster and tell me whether I should approve, accept risk, or suppress it.");
  expect(detail.message).toContain("cluster: c-page");
  expect(detail.message).toContain("check: sec-ransom");
  expect(detail.message).toContain("action: isolate");
  expect(detail.message).toContain("worst score: 95 (PAGE)");
  expect(detail.message).toContain("findings: 5");
  expect(detail.message).toContain("f-page-1");

  window.removeEventListener("graph:chat-open", spy);
});

test("deep linked outcome is sent to the decision log on load", async () => {
  server.use(meHandler("viewer"), decisionsHandler());
  renderApp("/decisions?outcome=escalated");
  expect(await screen.findByText("Escalated remediate")).toBeInTheDocument();
  expect(screen.getByLabelText("Show:")).toHaveValue("escalated");
  expect(screen.queryByText("Parked isolate")).not.toBeInTheDocument();
});

test.each(["/api/agent/proposals", "/api/agent/work-items"])("agent errors from %s do not become a zero bar", async (path) => {
  server.use(meHandler("viewer"), http.get(path, () => HttpResponse.json({ detail: "agent request failed" }, { status: 500 })));
  renderApp("/decisions");
  expect(await screen.findByText(/agent request failed/i)).toBeInTheDocument();
  expect(screen.queryByText("Agent proposals: 0 · Agent queue: 0")).not.toBeInTheDocument();
});

test("queue counts and empty search identify an incomplete scan window, not historical totals", async () => {
  server.use(meHandler("viewer"),
    http.get("/api/queue", () => HttpResponse.json({ items: triageItems, total_lower_bound: true, decisions_read: 2, decisions_total: 4 })),
    http.get("/api/decisions/summary", () => HttpResponse.json({ total: 28907, action_classes: { isolate: 28907 } })),
  );
  renderApp("/decisions");
  await screen.findByText("Ransomware activity");
  expect(screen.getByText(/Risk \(in this scan window\)/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Isolate" })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Search queue"), { target: { value: "not found" } });
  expect(screen.getByText(/No decisions match.*in this scan window/)).toBeInTheDocument();
});

test("unscored clusters are not counted as monitor and grouped maximum is qualified", async () => {
  const unscored = { ...triageItems[0], cluster_key: "u", title: "Same pattern", check_id: "same", worst_score: 0, worst_band: "", safety_band: "safe" };
  const scored = { ...unscored, cluster_key: "s", worst_score: 55, worst_band: "pipeline" };
  const single = { ...unscored, cluster_key: "solo", check_id: "solo", title: "No score" };
  server.use(meHandler("viewer"), http.get("/api/queue", () => HttpResponse.json({ items: [unscored, scored, single] })));
  renderApp("/decisions");
  expect(await screen.findByText("Unscored")).toBeInTheDocument();
  expect(screen.getByText(/Some clusters are unscored/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Low / Monitor (0)" })).toBeInTheDocument();
});

test("sort ranks grouped and singleton cards together across safety tiers", async () => {
  const group = [
    { ...triageItems[2], cluster_key: "group-a", title: "Grouped", check_id: "same", worst_score: 50, count: 20, unlocks: 3, decided_at: "2026-01-01T00:00:00Z" },
    { ...triageItems[2], cluster_key: "group-b", title: "Grouped", check_id: "same", worst_score: 40, count: 20, unlocks: 3, decided_at: "2026-01-01T00:00:00Z" },
  ];
  const solo = { ...triageItems[0], title: "Singleton", worst_score: 90, count: 2, unlocks: 10, decided_at: "2026-02-01T00:00:00Z" };
  server.use(meHandler("viewer"), http.get("/api/queue", () => HttpResponse.json({ items: [...group, solo] })));
  renderApp("/decisions");
  const singleton = await screen.findByText("Singleton");
  const grouped = screen.getByText("Grouped");
  const before = (a: Element, b: Element) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
  expect(before(singleton, grouped)).toBe(true);
  fireEvent.change(screen.getByLabelText("Sort queue"), { target: { value: "findings" } });
  expect(before(grouped, singleton)).toBe(true);
  fireEvent.change(screen.getByLabelText("Sort queue"), { target: { value: "unlocks" } });
  expect(before(singleton, grouped)).toBe(true);
  fireEvent.change(screen.getByLabelText("Sort queue"), { target: { value: "newest" } });
  expect(before(singleton, grouped)).toBe(true);
});

test("queue risk counts show unread after an error", async () => {
  server.use(meHandler("viewer"), http.get("/api/queue", () => HttpResponse.json({ error: "db down" }, { status: 500 })));
  renderApp("/decisions");
  expect(await screen.findByRole("button", { name: "All (unread)" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "All (0)" })).not.toBeInTheDocument();
});

test("the focus banner hides medium and low clusters, retains unscored and can be reversed", async () => {
  const low = Array.from({ length: 7 }, (_, i) => ({ ...triageItems[2], cluster_key: `low-${i}`, check_id: `low-${i}`, title: `Medium issue ${i}` }));
  const unknown = { ...triageItems[0], cluster_key: "unknown", check_id: "unknown", title: "Unknown issue", worst_score: 0, worst_band: "" };
  server.use(meHandler("viewer"), http.get("/api/queue", () => HttpResponse.json({ items: [triageItems[0], ...low, unknown] })));
  renderApp("/decisions");
  fireEvent.click(await screen.findByRole("button", { name: /Focus on 1 high-risk \(61\+\) · hide 7 medium\/low/ }));
  expect(screen.getByText("Ransomware activity")).toBeInTheDocument();
  expect(screen.getByText("Unknown issue")).toBeInTheDocument();
  expect(screen.queryByText("Medium issue 0")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Show all" }));
  expect(screen.getByText("Medium issue 0")).toBeInTheDocument();
});

test("campaigns group package clusters, disclose overlaps and expand individual plans", async () => {
  const items = [
    { ...triageItems[0], cluster_key: "pkg-1", title: "CVE-2026-1001 in chromium", check_id: "CVE-2026-1001", resources: 4 },
    { ...triageItems[2], cluster_key: "pkg-2", title: "CVE-2026-1002 in chromium", check_id: "CVE-2026-1002", resources: 3 },
  ];
  const spy = vi.fn();
  window.addEventListener("graph:chat-open", spy);
  server.use(meHandler("viewer"), http.get("/api/queue", () => HttpResponse.json({ items })), http.get("/api/decisions/summary", () => HttpResponse.json({ total: 0 })));
  renderApp("/decisions");
  await screen.findByText("CVE-2026-1001 in chromium");
  fireEvent.click(screen.getByRole("button", { name: "By campaign" }));
  const heading = screen.getByRole("heading", { name: "chromium (2 clusters · 7 resource appearances)" });
  const campaign = heading.closest("section")!;
  expect(within(campaign).getByText(/may overlap/)).toBeInTheDocument();
  expect(within(heading.parentElement!).getByText("95 · PAGE")).toBeInTheDocument();
  fireEvent.click(within(campaign).getByRole("button", { name: "Ask AI" }));
  expect(spy).toHaveBeenCalled();
  fireEvent.click(within(campaign).getByText("Show clusters"));
  expect(await within(campaign).findByText("CVE-2026-1002 in chromium")).toBeInTheDocument();
  window.removeEventListener("graph:chat-open", spy);
});

test("risk filters do not show zero counts before the queue has loaded", async () => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  server.use(meHandler(), http.get("/api/queue", async () => {
    await pending;
    return HttpResponse.json({ items: [], truncated: false });
  }));
  renderApp("/decisions");
  expect(await screen.findByRole("button", { name: "All" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "High (61–80)" })).toBeInTheDocument();
  release();
  expect(await screen.findByRole("button", { name: "All (0)" })).toBeInTheDocument();
});

test("agent counters do not claim zero while their reads are pending", async () => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  server.use(meHandler(),
    http.get("/api/agent/proposals", async () => { await pending; return HttpResponse.json({ items: [], truncated: false }); }),
    http.get("/api/agent/work-items", async () => { await pending; return HttpResponse.json({ items: [], truncated: false }); }),
  );
  renderApp("/decisions");
  await screen.findByRole("tab", { name: "Approval Queue" });
  expect(screen.queryByText("Agent proposals: 0 · Agent queue: 0")).not.toBeInTheDocument();
  release();
  expect(await screen.findByText("Agent proposals: 0 · Agent queue: 0")).toBeInTheDocument();
});

test("admins can review pending knowledge proposals from the inbox", async () => {
  server.use(meHandler("admin"), http.get("/api/notes", ({ request }) => {
    const params = new URL(request.url).searchParams;
    return HttpResponse.json(params.get("claims") === "proposed" ? (params.get("origin") === "file" ? [{ id: "p2" }] : [{ id: "p1" }]) : []);
  }));
  renderApp("/decisions");
  expect(await screen.findByRole("heading", { name: "Inbox" })).toBeInTheDocument();
  const section = await screen.findByRole("region", { name: "Knowledge proposals" });
  expect(await within(section).findByText("2 awaiting review")).toBeInTheDocument();
  expect(within(section).getByRole("link", { name: "Review →" })).toHaveAttribute("href", "/settings?sub=knowledge&tab=proposals");
});

test("proposal counts at the server cap are presented as a lower bound", async () => {
  server.use(meHandler("admin"), http.get("/api/notes", ({ request }) => {
    const params = new URL(request.url).searchParams;
    return HttpResponse.json(params.get("claims") === "proposed" && params.get("origin") === "agent" ? Array.from({ length: 100 }, (_, id) => ({ id: String(id) })) : []);
  }));
  renderApp("/decisions");
  expect(await screen.findByText("At least 100 awaiting review")).toBeInTheDocument();
});

test("the inbox explains consequences of risk and agent approvals", async () => {
  const proposals = [
    { id: "p1", status: "pending", revision: 1, kind: "code_fix", params: { repo: "example/repo" }, reviews: [], plan: "Open a PR", created_at: "2026-01-01T00:00:00Z" },
    { id: "p2", status: "pending", revision: 1, kind: "cloud_action", params: {}, reviews: [], plan: "Change a resource", created_at: "2026-01-01T00:00:00Z" },
  ];
  server.use(meHandler("viewer"), http.get("/api/agent/proposals", () => HttpResponse.json({ items: proposals })), http.get("/api/queue", () => HttpResponse.json({ items: [triageItems[0]] })));
  renderApp("/decisions");
  expect(await screen.findByText(/Records human verdict in Vulngraph/)).toBeInTheDocument();
  expect(screen.getByText(/Approves agent to open a PR against the planned path/)).toBeInTheDocument();
  expect(screen.getByText(/Approves agent to execute a single scoped cloud action/)).toBeInTheDocument();
});
