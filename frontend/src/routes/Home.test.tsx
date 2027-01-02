import { delay, http, HttpResponse } from "msw";
import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const summary = {
  total: 100,
  by_severity: {},
  by_band: { page: 4 },
  unenriched: 6,
  by_must_fix_class: { must_fix: 1 },
};
const connector = {
  id: "c1",
  type: "aws",
  name: "source",
  sync_status: "ok",
  health: "ok",
  last_synced_at: "2026-01-01T00:00:00Z",
};
const event = {
  kind: "new_exposure",
  asset_id: "asset-1",
  asset_name: "server",
  asset_type: "instance",
  detected_at: "2026-01-01T00:00:00Z",
  findings_count: 0,
  max_score: 0,
};
const exposed = (
  by_kind: { value: string; count: number }[],
  complete = true,
) => ({ since: "24h", complete, by_kind, events: [], groups: [] });
function base() {
  return [
    meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json(summary)),
    http.get("/api/connectors", () => HttpResponse.json([connector])),
    http.get("/api/compliance", () =>
      HttpResponse.json({
        total: 10,
        passing: 5,
        failing: 3,
        partial: 0,
        not_assessed: 2,
        out_of_scope: 0,
        controls: [],
      }),
    ),
    http.get("/api/queue/summary", () =>
      HttpResponse.json({ proposals: 3, verdicts: 2 }),
    ),
    http.get("/api/decisions", () =>
      HttpResponse.json({ items: [], next_cursor: "" }),
    ),
    http.get("/api/drift/events", () => HttpResponse.json({ events: [event] })),
    http.get("/api/drift/view", () =>
      HttpResponse.json(exposed([{ value: "new_exposure", count: 1 }])),
    ),
    http.get("/api/graph/status", () =>
      HttpResponse.json({ ready: true, state: "ready" }),
    ),
  ];
}

test("action links and coverage report the measured sets", async () => {
  server.use(...base());
  renderApp("/home");
  expect(
    (await screen.findByText("1 urgent finding")).closest("a"),
  ).toHaveAttribute("href", "/investigate/findings?view=urgent");
  expect(
    screen.getByText("4 findings scored 81+ →").closest("a"),
  ).toHaveAttribute(
    "href",
    "/investigate/findings?view=all&band=page&grouped=false",
  );
  expect(
    screen.getByText("Decisions awaiting review").closest("a"),
  ).toHaveAttribute("href", "/decisions");
  expect(await screen.findByText("6 awaiting scoring")).toBeInTheDocument();
  expect(
    screen.getByText(/3 failing · 2 not assessed/).closest("a"),
  ).toHaveAttribute("href", "/compliance");
  expect(
    screen.getByText(/Connectors: 1\/1 synced/).closest("a"),
  ).toHaveAttribute("href", "/settings?sub=connectors");
  expect(
    screen.queryByText(/not yet proven|No actionable findings/),
  ).not.toBeInTheDocument();
});

test("an incomplete queue does not claim a lower bound on verdict groups", async () => {
  server.use(
    http.get("/api/queue/summary", () =>
      HttpResponse.json({
        proposals: 10,
        verdicts: 7,
        truncated: true,
        decisions_read: 100,
        decisions_total: 500,
      }),
    ),
    ...base(),
  );
  renderApp("/home");
  expect(
    await screen.findByText(
      "Review count incomplete · 100 of 500 decisions checked",
    ),
  ).toBeInTheDocument();
  expect(screen.queryByText(/at least/)).not.toBeInTheDocument();
});

test("missing urgency classes and failed connectors are not an all-clear", async () => {
  server.use(
    http.get("/api/findings/summary", () =>
      HttpResponse.json({ ...summary, by_must_fix_class: undefined }),
    ),
    http.get("/api/connectors", () => new HttpResponse(null, { status: 500 })),
    ...base(),
  );
  renderApp("/home");
  expect(
    await screen.findByText("Urgent findings unknown"),
  ).toBeInTheDocument();
  expect(
    await screen.findByText(/Connectors: status unavailable/),
  ).toBeInTheDocument();
  expect(screen.queryByText(/No actionable findings/)).not.toBeInTheDocument();
});

test("partial connectors and incomplete scoring remain visible", async () => {
  server.use(
    http.get("/api/connectors", () =>
      HttpResponse.json([{ ...connector, health: "partial" }]),
    ),
    ...base(),
  );
  renderApp("/home");
  expect((await screen.findAllByText(/1 partial/)).length).toBeGreaterThan(0);
  expect(screen.getByText("6 awaiting scoring")).toBeInTheDocument();
  expect(screen.queryByText(/synced just now/)).not.toBeInTheDocument();
});

test("the capped feed and exposure window state their limitations and link directly to the asset", async () => {
  server.use(
    http.get("/api/drift/events", () =>
      HttpResponse.json({ events: [event], truncated: true }),
    ),
    http.get("/api/drift/view", () =>
      HttpResponse.json(exposed([{ value: "new_asset", count: 2 }], false)),
    ),
    ...base(),
  );
  renderApp("/home");
  expect(
    await screen.findByText(/1\+ events observed · feed incomplete/),
  ).toHaveTextContent("2+ first seen with a public IP");
  expect(screen.getByText("server").closest("a")).toHaveAttribute(
    "href",
    "/investigate/assets/asset-1",
  );
});

test("measured elsewhere is a disclosure, not a capacity alarm", async () => {
  server.use(
    http.get("/api/graph/status", () =>
      HttpResponse.json({
        ready: true,
        state: "ready",
        worker_capacity: { state: "unknown", measured_elsewhere: true },
      }),
    ),
    ...base(),
  );
  renderApp("/home");
  const coverage = (await screen.findByText("Data coverage")).closest(
    "section",
  )!;
  expect(
    (await within(coverage).findByText("Worker capacity: unknown")).closest(
      "details",
    ),
  ).not.toHaveAttribute("open");
  expect(
    screen.queryByText("Worker capacity cannot be measured"),
  ).not.toBeInTheDocument();
});

test("Home does not fetch data for the removed signals and footer", async () => {
  const requests: string[] = [];
  const listener = ({ request }: { request: Request }) =>
    requests.push(new URL(request.url).pathname + new URL(request.url).search);
  server.events.on("request:start", listener);
  try {
    server.use(...base());
    renderApp("/home");
    await screen.findByText("1 urgent finding");
    expect(requests).toContain("/api/decisions?limit=3");
    expect(requests).not.toContain("/api/decisions/summary");
    expect(requests).not.toContain("/api/assets/summary");
    expect(
      requests.some((url) => url.startsWith("/api/findings/clusters")),
    ).toBe(false);
  } finally {
    server.events.removeListener("request:start", listener);
  }
});

test("loading is not presented as zero", async () => {
  server.use(
    http.get("/api/findings/summary", async () => {
      await delay("infinite");
      return HttpResponse.json(summary);
    }),
    ...base(),
  );
  renderApp("/home");
  expect(
    await screen.findByText("Loading urgent findings…"),
  ).toBeInTheDocument();
  expect(screen.getByText(/Loading score count/)).toBeInTheDocument();
  expect(screen.queryByText("Urgent findings unknown")).not.toBeInTheDocument();
  expect(screen.queryByText("0 urgent findings")).not.toBeInTheDocument();
});

test("drilling into Urgent reuses the fresh finding summary", async () => {
  let summaries = 0;
  server.use(
    http.get("/api/findings/summary", () => { summaries++; return HttpResponse.json(summary); }),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
    ...base(),
  );
  renderApp("/home");
  const link = (await screen.findByText("1 urgent finding")).closest("a")!;
  const { fireEvent, waitFor } = await import("@testing-library/react");
  fireEvent.click(link);
  await screen.findByRole("tab", { name: /Urgent/ });
  await waitFor(() => expect(summaries).toBe(1));
});

test("first-run and failed scoring do not read as healthy", async () => {
  server.use(
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/findings/summary", () => new HttpResponse(null, { status: 500 })),
    ...base(),
  );
  renderApp("/home");
  expect(await screen.findByText("Connect your first source")).toBeInTheDocument();
  expect(await screen.findByText("Scoring status unavailable")).toBeInTheDocument();
  expect(screen.queryByText(/No actionable findings/)).not.toBeInTheDocument();
});

test("changes and decisions show no more than three rows", async () => {
  server.use(
    http.get("/api/drift/events", () => HttpResponse.json({ events: Array.from({ length: 5 }, (_, i) => ({ ...event, asset_id: `asset-${i}`, asset_name: `host-${i}` })) })),
    http.get("/api/decisions", () => HttpResponse.json({ items: Array.from({ length: 5 }, (_, i) => ({ id: `d-${i}`, actor: "agent", action: `decision-${i}`, ts: "2026-01-01T00:00:00Z" })) })),
    ...base(),
  );
  renderApp("/home");
  expect(await screen.findByText("host-0")).toBeInTheDocument();
  expect(screen.queryByText("host-3")).not.toBeInTheDocument();
  expect((await screen.findAllByText("decision-0")).length).toBeGreaterThan(0);
  expect(screen.queryByText("decision-3")).not.toBeInTheDocument();
});

test("a runtime alert is separate from findings and a blocked worker raises a banner", async () => {
  server.use(
    http.get("/api/findings/summary", () => HttpResponse.json({ ...summary, runtime_alerts: 2 })),
    http.get("/api/graph/status", () => HttpResponse.json({ ready: true, state: "ready", worker_capacity: { state: "capacity_blocked", reason: "Increase worker memory", waiting: 0, deferred: 1 } })),
    ...base(),
  );
  renderApp("/home");
  expect(await screen.findByText(/2 open runtime alerts/)).toBeInTheDocument();
  expect(await screen.findByText("Graph refresh is waiting for memory")).toBeInTheDocument();
});


test("zero scored findings with unscored findings is not an all-clear", async () => {
  server.use(http.get("/api/findings/summary", () => HttpResponse.json({ ...summary, by_band: {}, by_must_fix_class: { unknown: 40 }, unenriched: 40 })), ...base());
  renderApp("/home");
  const urgent = (await screen.findByText("0 urgent findings")).closest("a")!;
  expect(urgent).toHaveTextContent("40 findings not scored yet — not an all-clear");
  expect(screen.getByText("0 findings scored 81+ (40 not scored yet) →")).toBeInTheDocument();
});

test("first run does not show empty connector and benchmark counts", async () => {
  server.use(http.get("/api/connectors", () => HttpResponse.json([])), http.get("/api/compliance", () => HttpResponse.json({ total: 0, passing: 0, failing: 0, partial: 0, not_assessed: 0, out_of_scope: 0, controls: [] })), ...base());
  renderApp("/home");
  await screen.findByText("Connect your first source");
  expect(screen.queryByText(/Connectors: 0\/0 synced/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Benchmark controls: 0 of 0 passing/)).not.toBeInTheDocument();
});
