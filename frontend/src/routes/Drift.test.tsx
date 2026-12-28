import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const ev = {
  kind: "new_asset" as const,
  asset_id: "i-1",
  asset_name: "web",
  asset_type: "ec2_instance",
  provider: "aws",
  account_id: "111111111111",
  region: "us-east-2",
  detected_at: "2026-06-14T00:00:00Z",
  findings_count: 0,
  max_score: 0,
  findings_known: true,
  score_known: true,
};

const asset = {
  id: "i-1",
  name: "web",
  type: "ec2_instance",
  provider: "aws",
  region: "eu-west-1",
  graph_base_score: 0, risk_known: true, finding_count: 0, max_score: 0,
  last_seen: "2026-06-14T00:00:00Z",
  environment: "unknown",
  environment_source: "",
};

type Ev = typeof ev & Record<string, unknown>;

function group(sample: Ev, over: Record<string, unknown> = {}) {
  return {
    key: `k-${sample.asset_id}`, kind: sample.kind, asset_type: sample.asset_type, provider: sample.provider,
    account_id: sample.account_id, region: sample.region, pattern: sample.asset_name, mute_mask: "", mute_name: sample.asset_name,
    count: 1, findings_count: sample.findings_count, findings_unknown: sample.findings_known ? 0 : 1,
    max_score: sample.max_score, score_unknown: sample.score_known ? 0 : 1, hidden: 0,
    first_detected: sample.detected_at, last_detected: sample.detected_at, sample, ...over,
  };
}

const volumes = group({ ...ev, asset_id: "vol-0abc", asset_name: "vol-0abc", asset_type: "ebs_volume", findings_count: 3, max_score: 24 }, {
  key: "k-vols", pattern: "vol-#", mute_mask: "vol-#", mute_name: "", count: 47, findings_count: 47,
});

function view(over: Record<string, unknown> = {}) {
  return {
    since: "24h", complete: true, window_ceiling: 20000, scanned: 48, total: 48, hidden: 0,
    by_kind: [{ value: "new_asset", count: 48 }],
    facets: {
      providers: [{ value: "aws", count: 48 }],
      accounts: [{ value: "111111111111", count: 48 }],
      regions: [{ value: "us-east-2", count: 48 }],
      asset_types: [{ value: "ebs_volume", count: 47 }, { value: "ec2_instance", count: 1 }],
    },
    groups: [volumes, group(ev)], groups_total: 2, events: [], events_total: 0, mute_hits: [],
    ...over,
  };
}

// requests records every /api/drift/view query string.
function serveView(body: (sp: URLSearchParams) => unknown, requests: URLSearchParams[] = []) {
  return http.get("/api/drift/view", ({ request }) => {
    const sp = new URL(request.url).searchParams;
    requests.push(sp);
    return HttpResponse.json(body(sp) as Record<string, unknown>);
  });
}

test("churn collapses into one counted row, with exact totals and a labelled risk", async () => {
  server.use(meHandler("viewer"), serveView(() => view()));
  renderApp("/investigate/drift");

  expect(await screen.findByText("vol-#")).toBeInTheDocument();
  expect(screen.getByText("ebs_volume first seen")).toBeInTheDocument();
  expect(screen.getByText("risk 24")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /First seen 48/ })).toBeInTheDocument();
  expect(screen.queryByText(/capped/)).not.toBeInTheDocument();
  expect(screen.queryByText(/\?/, { selector: "button" })).not.toBeInTheDocument();
});

test("expanding a group lists its members, and a member opens the asset slide-over", async () => {
  const requests: URLSearchParams[] = [];
  const member = { ...ev, asset_id: "i-1", asset_name: "web" };
  server.use(
    meHandler("viewer"),
    serveView((sp) => (sp.get("group") ? view({ groups: [], events: [member], events_total: 1 }) : view({ groups: [volumes] })), requests),
    http.get("/api/assets/i-1", () => HttpResponse.json(asset)),
    http.get("/api/assets/i-1/blast-radius", () =>
      HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [asset], edges: [] }),
    ),
    http.get("/api/assets/i-1/changes", () => HttpResponse.json({ changes: [] })),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp("/investigate/drift");

  fireEvent.click(await screen.findByText("vol-#"));
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(requests.some((sp) => sp.get("group") === "k-vols" && sp.get("view") === "flat")).toBe(true);

  fireEvent.click(screen.getByText("web"));
  expect(await screen.findByLabelText("Asset detail")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Drift" })).toBeInTheDocument();
});

test("a facet filter is a server filter kept in the URL", async () => {
  const requests: URLSearchParams[] = [];
  server.use(meHandler("viewer"), serveView(() => view(), requests));
  const { router } = renderApp("/investigate/drift");

  await screen.findByText("vol-#");
  fireEvent.click(screen.getByRole("button", { name: /Asset type/ }));
  const menu = screen.getByRole("listbox", { name: "Asset type" });
  expect(within(menu).getByText("47")).toBeInTheDocument();
  fireEvent.click(within(menu).getByLabelText(/ebs_volume/));

  await waitFor(() => expect(requests.some((sp) => sp.get("type") === "ebs_volume")).toBe(true));
  expect((router.state.location.search as Record<string, unknown>).type).toBe("ebs_volume");

  fireEvent.click(screen.getByLabelText("Has findings"));
  await waitFor(() => expect(requests.some((sp) => sp.get("has_findings") === "true" && sp.get("type") === "ebs_volume")).toBe(true));
});

test("the (none) facet value selects the changes with no account", async () => {
  const requests: URLSearchParams[] = [];
  const facets = { ...view().facets, accounts: [{ value: "111111111111", count: 48 }, { value: "", count: 3 }] };
  server.use(meHandler("viewer"), serveView(() => view({ facets }), requests));
  const { router } = renderApp("/investigate/drift");

  await screen.findByText("vol-#");
  fireEvent.click(screen.getByRole("button", { name: /Account/ }));
  const menu = screen.getByRole("listbox", { name: "Account" });
  expect(menu).toHaveClass("vg-popover");
  const none = within(menu).getByLabelText(/\(none\)/);
  fireEvent.click(none);

  await waitFor(() => expect(requests.some((sp) => sp.get("account") === "(none)")).toBe(true));
  expect((router.state.location.search as Record<string, unknown>).account).toBe("(none)");
  expect(within(screen.getByRole("listbox", { name: "Account" })).getByLabelText(/\(none\)/)).toBeChecked();
});

test("the URL's filters reach the server on load", async () => {
  const requests: URLSearchParams[] = [];
  server.use(meHandler("viewer"), serveView(() => view(), requests));
  renderApp("/investigate/drift?since=168h&kind=new_exposure&account=111111111111&exposed=true&q=bastion");
  await screen.findByText("vol-#");
  const sp = requests[0];
  expect(sp.get("since")).toBe("168h");
  expect(sp.get("kind")).toBe("new_exposure");
  expect(sp.get("account")).toBe("111111111111");
  expect(sp.get("exposed")).toBe("true");
  expect(sp.get("q")).toBe("bastion");
});

test("hidden changes are counted on the page and can be shown", async () => {
  const requests: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    serveView(() => view({ hidden: 12, mute_hits: [{ id: "m1", hidden: 12 }] }), requests),
    http.get("/api/drift/mutes", () => HttpResponse.json({ mutes: [{
      id: "m1", kind: "new_asset", asset_type: "ebs_snapshot", provider: "", account_id: "111111111111", region: "",
      name: "", name_mask: "snap-#", name_glob: "", reason: "backups", created_by: "admin@acme.test", created_at: "2026-06-14T00:00:00Z",
      expires_at: "2027-01-14T00:00:00Z",
    }] })),
  );
  renderApp("/investigate/drift");

  fireEvent.click(await screen.findByRole("button", { name: /Hidden \(12\)/ }));
  expect(await screen.findByText(/ebs_snapshot names like snap-#/)).toBeInTheDocument();
  expect(screen.getByText("backups")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Remove" })).not.toBeInTheDocument();

  fireEvent.click(screen.getByLabelText("Show hidden"));
  await waitFor(() => expect(requests.some((sp) => sp.get("show_hidden") === "true")).toBe(true));
});

test("an admin hides a group with a rule the server stores, seeing what it covers first", async () => {
  let posted: Record<string, unknown> | undefined;
  const previews: URLSearchParams[] = [];
  server.use(
    meHandler("admin"),
    serveView(() => view()),
    http.get("/api/drift/mutes/preview", ({ request }) => {
      previews.push(new URL(request.url).searchParams);
      return HttpResponse.json({ since: "24h", complete: true, matches: 47 });
    }),
    http.post("/api/drift/mutes", async ({ request }) => {
      posted = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ id: "m1", ...posted, created_by: "a", created_at: "2026-06-14T00:00:00Z", expires_at: "2027-01-14T00:00:00Z" }, { status: 201 });
    }),
  );
  renderApp("/investigate/drift");

  await screen.findByText("vol-#");
  fireEvent.click(screen.getAllByRole("button", { name: "Hide…" })[0]);
  const dialog = screen.getByRole("dialog", { name: "Hide changes" });
  expect(within(dialog).getByText(/Findings, scores and alerts are untouched/)).toBeInTheDocument();
  expect(await within(dialog).findByText("47")).toBeInTheDocument();
  expect(within(dialog).getByText(/in the current 24h window; it keeps hiding matching changes until it expires/)).toBeInTheDocument();
  expect(previews[0].get("name_mask")).toBe("vol-#");
  expect(previews[0].get("name_glob")).toBeNull();
  expect(within(dialog).queryByRole("option", { name: "Never" })).not.toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: "Hide" }));

  await waitFor(() => expect(posted).toBeDefined());
  expect(posted).toMatchObject({ asset_type: "ebs_volume", kind: "new_asset", account_id: "111111111111", region: "us-east-2", name_mask: "vol-#" });
  expect(posted?.name_glob).toBeUndefined();
  expect(typeof posted?.expires_at).toBe("string");
});

test("a viewer is not offered to hide", async () => {
  server.use(meHandler("viewer"), serveView(() => view()));
  renderApp("/investigate/drift");
  await screen.findByText("vol-#");
  expect(screen.queryByRole("button", { name: "Hide…" })).not.toBeInTheDocument();
});

test("a window over the ceiling says its counts are lower bounds", async () => {
  server.use(meHandler("viewer"), serveView(() => view({ complete: false })));
  renderApp("/investigate/drift");
  expect(await screen.findByText(/holds more than 20,000 changes/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /First seen ≥ 48/ })).toBeInTheDocument();
});

test("a name read for the first time is labelled as recorded, not changed", async () => {
  const rec = { ...ev, kind: "changed" as const, field: "name", old_value: "i-1", new_value: "web", first_recorded: true };
  server.use(meHandler("viewer"), serveView(() => view({ groups: [group(rec as unknown as Ev)] })));
  renderApp("/investigate/drift");
  expect(await screen.findByText(/Name recorded/)).toBeInTheDocument();
});

test("a failed findings lookup reads as unknown, not as no findings", async () => {
  server.use(meHandler("viewer"), serveView(() => view({ groups: [group(ev), group({ ...ev, asset_id: "i-2", asset_name: "db", findings_known: false })] })));
  renderApp("/investigate/drift");
  expect(await screen.findByText("Findings unknown")).toBeInTheDocument();
  expect(screen.getAllByText("No findings")).toHaveLength(1);
});

// A first sighting with a public IP is not an exposure change.
test("a first-seen asset with a public IP is not called newly exposed", async () => {
  server.use(meHandler("viewer"), serveView(() => view({ groups: [group({ ...ev, public_ip: "203.0.113.7" })] })));
  renderApp("/investigate/drift");
  expect(await screen.findByText("203.0.113.7")).toBeInTheDocument();
  expect(screen.queryByText(/internet-reachable/i)).not.toBeInTheDocument();
});

test("the drift page shows the analysis panel above the changes, labelled advisory", async () => {
  server.use(
    meHandler("viewer"),
    serveView(() => view()),
    http.get("/api/drift/analyses", () =>
      HttpResponse.json({
        enabled: true,
        analyses: [{
          batch_id: "b1", connector_id: "c1", window_start: "2026-06-14T00:00:00Z", window_end: "2026-06-14T01:00:00Z",
          status: "unknown", unknown_reason: "llm_error", summary: "", changes: [], exposure_judgement: "",
          scan_recommendation: "unknown", reason: "",
          confidence: "low", evidence: [], truncated: false, source: "llm", advisory: true,
        }],
      }),
    ),
  );
  renderApp("/investigate/drift");
  expect(await screen.findByText("Scan unknown")).toBeInTheDocument();
  expect(screen.getByText("AI-derived, advisory")).toBeInTheDocument();
});

test("with drift analysis off the drift page says so", async () => {
  server.use(meHandler("viewer"), serveView(() => view()));
  renderApp("/investigate/drift");
  expect(await screen.findByText("DRIFT_ANALYSIS_ENABLED=true")).toBeInTheDocument();
});

test("hiding a new exposure needs a second confirmation and is never offered everywhere", async () => {
  let posted: Record<string, unknown> | undefined;
  const exposed = group({ ...ev, kind: "new_exposure" as never, asset_id: "i-9", asset_name: "bastion", public_ip: "203.0.113.7" });
  server.use(
    meHandler("admin"),
    serveView(() => view({ groups: [exposed] })),
    http.get("/api/drift/mutes/preview", () => HttpResponse.json({ since: "24h", complete: true, matches: 1 })),
    http.post("/api/drift/mutes", async ({ request }) => {
      posted = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ id: "m1", ...posted, created_by: "a", created_at: "2026-06-14T00:00:00Z", expires_at: "2027-01-14T00:00:00Z" }, { status: 201 });
    }),
  );
  renderApp("/investigate/drift");

  await screen.findByText("bastion");
  fireEvent.click(screen.getByRole("button", { name: "Hide…" }));
  const dialog = screen.getByRole("dialog", { name: "Hide changes" });
  expect(within(dialog).queryByText(/everywhere/)).not.toBeInTheDocument();
  const hide = within(dialog).getByRole("button", { name: "Hide" });
  expect(hide).toBeDisabled();
  fireEvent.click(within(dialog).getByLabelText(/hides assets becoming internet-reachable/));
  fireEvent.click(hide);
  await waitFor(() => expect(posted).toBeDefined());
  expect(posted).toMatchObject({ kind: "new_exposure", account_id: "111111111111", confirm_exposure: true });
});

test("the total never counts the hidden changes it shows", async () => {
  server.use(meHandler("viewer"), serveView(() => view({ total: 30, hidden: 18, mute_hits: [{ id: "m1", hidden: 18 }] })));
  renderApp("/investigate/drift?show_hidden=true");
  expect(await screen.findByText(/plus 18 hidden shown/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Hidden \(18\)/ })).toBeInTheDocument();
});

test("hiding a single change hides that exact name, never its siblings", async () => {
  let posted: Record<string, unknown> | undefined;
  server.use(
    meHandler("admin"),
    serveView(() => view({ groups: [group({ ...ev, asset_name: "prod-db-01" })] })),
    http.get("/api/drift/mutes/preview", () => HttpResponse.json({ since: "24h", complete: true, matches: 1 })),
    http.post("/api/drift/mutes", async ({ request }) => {
      posted = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ id: "m1", ...posted, created_by: "a", created_at: "2026-06-14T00:00:00Z", expires_at: "2027-01-14T00:00:00Z" }, { status: 201 });
    }),
  );
  renderApp("/investigate/drift");
  await screen.findByText("prod-db-01");
  fireEvent.click(screen.getByRole("button", { name: "Hide…" }));
  fireEvent.click(within(screen.getByRole("dialog", { name: "Hide changes" })).getByRole("button", { name: "Hide" }));
  await waitFor(() => expect(posted).toBeDefined());
  expect(posted).toMatchObject({ name: "prod-db-01" });
  expect(posted?.name_mask).toBeUndefined();
});

test("switching the window withholds the previous window's counts until the new ones load", async () => {
  let open: () => void = () => {};
  const gate = new Promise<void>((r) => { open = r; });
  server.use(
    meHandler("viewer"),
    http.get("/api/drift/view", async ({ request }) => {
      if (new URL(request.url).searchParams.get("since") === "168h") {
        await gate;
        return HttpResponse.json(view({ since: "168h", total: 900, by_kind: [{ value: "new_asset", count: 900 }] }));
      }
      return HttpResponse.json(view());
    }),
  );
  renderApp("/investigate/drift");
  expect(await screen.findByRole("button", { name: /First seen 48/ })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "7d" }));
  expect(await screen.findByText(/Updating… the counts and rows below are the previous view's/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /First seen 48/ })).not.toBeInTheDocument();
  expect(screen.queryByText(/matching the filters/)).not.toBeInTheDocument();

  open();
  expect(await screen.findByRole("button", { name: /First seen 900/ })).toBeInTheDocument();
  expect(screen.queryByText(/Updating…/)).not.toBeInTheDocument();
});
