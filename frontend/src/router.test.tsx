import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "./test/setup";
import { meHandler } from "./test/handlers";
import { renderApp } from "./test/render";
import { MOVED_PAGES } from "./router";

// Every page that moved under /investigate keeps its old top-level path as a
// redirect: /identity answered "Not Found" on the live deployment.
test.each(Object.entries(MOVED_PAGES))("%s redirects to %s", async (from, to) => {
  server.use(meHandler("viewer"));
  const { router } = renderApp(from);
  await waitFor(() => expect(router.state.location.pathname).toBe(to));
});

test.each([
  ["/findings/f-1", "/investigate/findings/f-1"],
  ["/assets/a-1", "/investigate/assets/a-1"],
])("detail page %s keeps its id", async (from, to) => {
  server.use(meHandler("viewer"));
  const { router } = renderApp(from);
  await waitFor(() => expect(router.state.location.pathname).toBe(to));
});

test("asset intent prefetch warms the first list page in infinite-query form", async () => {
  server.use(meHandler("viewer"), http.get("/api/assets", () => HttpResponse.json({ items: [], next_cursor: "" })));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/investigate/assets" });
  await waitFor(() => expect(client.getQueryData(["asset-list", "kind=resource&sort=risk"])).toMatchObject({ pages: [{ items: [] }], pageParams: [""] }));
});

test("filtered drift intent does not warm the default view", async () => {
  let reads = 0;
  server.use(meHandler("viewer"), http.get("/api/drift/view", () => { reads++; return HttpResponse.json({}); }));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/investigate/drift", search: { since: "1h" } });
  expect(reads).toBe(0);
  expect(client.getQueryState(["drift-view", "/api/drift/view?since=24h&limit=50"])).toBeUndefined();
});

test.each([["all", ""], ["identity", "identity"]])("asset intent uses the %s kind for facets", async (searchKind, kind) => {
  let requestedKind: string | null = null;
  server.use(meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => { requestedKind = new URL(request.url).searchParams.get("kind") ?? ""; return HttpResponse.json({ facets: true }); }),
    http.get("/api/assets", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/investigate/assets", search: { kind: searchKind } });
  await waitFor(() => expect(client.getQueryData(["asset-facets", kind])).toEqual({ facets: true }));
  expect(requestedKind).toBe(kind);
});

test("preloading twice reuses fresh query data", async () => {
  let reads = 0;
  server.use(meHandler("viewer"), http.get("/api/findings/summary", () => { reads++; return HttpResponse.json({ warmed: true }); }));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/home" });
  await waitFor(() => expect(reads).toBe(1));
  await waitFor(() => expect(client.getQueryData(["finding-summary"])).toEqual({ warmed: true }));
  await router.preloadRoute({ to: "/home" });
  expect(reads).toBe(1);
  expect(client.getQueryDefaults(["finding-summary"]).staleTime).toBe(30_000);
});

test("navigating after asset intent reuses the warmed first page", async () => {
  let reads = 0;
  server.use(meHandler("viewer"),
    http.get("/api/assets", () => { reads++; return HttpResponse.json({ items: [], next_cursor: "" }); }),
    http.get("/api/assets/facets", () => HttpResponse.json({ total: 0, kinds: [], by_provider: {}, by_type: {}, by_region: {}, accounts: [], tag_keys: { items: [] }, owners: { items: [] }, unknown_counts: [] })),
  );
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/investigate/assets" });
  await waitFor(() => expect(client.getQueryData(["asset-list", "kind=resource&sort=risk"])).toBeDefined());
  await router.navigate({ to: "/investigate/assets" });
  await screen.findByText(/No assets/i);
  expect(reads).toBe(1);
});

test("an unauthorized preload expires an established session", async () => {
  server.use(meHandler("viewer"), http.get("/api/compliance", () => HttpResponse.json({ detail: "unauthorized" }, { status: 401 })));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/compliance" });
  await waitFor(() => expect(client.getQueryData(["session-expired"])).toBe(true));
});

test("a DSPM preload keeps graph restart retries after navigation", async () => {
  let reads = 0;
  const summary = {
    stores: { total: 0, sensitive: 0, secret_vault: 0, internal: 0 },
    confidence: { asserted: 0, inferred: 0, unknown: 0 },
    exposure: { public_confirmed: 0, public_possible: 0, public_unobserved: 0, network_exposed: 0, public_or_exposed: 0 },
    encryption: { unencrypted: 0, encrypted: 0, unknown: 0, observed_types: [], coverage_pct: 0 },
    classes: [], method: "", caveat: "",
  };
  server.use(meHandler("viewer"), http.get("/api/dspm/summary", () => {
    reads++;
    return reads === 1
      ? HttpResponse.json({ detail: "graph engine unavailable: restarting" }, { status: 503 })
      : HttpResponse.json(summary);
  }));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/investigate/dspm" });
  await waitFor(() => expect(reads).toBe(1));
  await router.navigate({ to: "/investigate/dspm" });
  await waitFor(() => expect(client.getQueryData(["dspm-summary"])).toEqual(summary), { timeout: 3000 });
  expect(reads).toBe(2);
});

test("an unknown path shows a useful Not Found inside the app shell", async () => {
  server.use(meHandler("viewer"));
  renderApp("/no-such-page");
  expect(await screen.findByText("Page not found")).toBeInTheDocument();
  expect(screen.getByText("/no-such-page")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Go to Home/ })).toHaveAttribute("href", "/home");
  // The sidebar is still there to navigate from.
  expect(screen.getAllByRole("navigation").length).toBeGreaterThan(0);
});

// A shared filtered link survives the move.
test.each([
  ["/findings?view=all&band=page", "/investigate/findings", { view: "all", band: "page" }],
  ["/assets?provider=unattributed", "/investigate/assets", { provider: "unattributed" }],
  ["/identity?tab=people", "/investigate/identity", { tab: "people" }],
])("%s keeps its query string", async (from, to, search) => {
  server.use(meHandler("viewer"));
  const { router } = renderApp(from);
  await waitFor(() => expect(router.state.location.pathname).toBe(to));
  expect(router.state.location.search).toMatchObject(search);
});

// Hovering a link to a finding warms its detail read, so the page opens on
// cached data instead of waiting on /api/findings/{id}.
test("hovering a finding link prefetches the finding", async () => {
  let fetched = 0;
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () =>
      HttpResponse.json({
        items: [{ check_id: "c1", title: "Open SSH", severity: "high", source: "cspm", max_score: 90, worst_band: "page",
          instances: 1, resources: 1, known_exploited: false, last_detected: "2026-06-10T00:00:00Z", top_finding_id: "f-hover" }],
        total_checks: 1, truncated: false,
      })),
    http.get("/api/findings/f-hover", () => {
      fetched++;
      return HttpResponse.json({ detail: "not needed" }, { status: 404 });
    }),
  );
  const { client } = renderApp("/home");
  const link = await screen.findByRole("link", { name: "Open SSH" });
  expect(fetched).toBe(0);
  fireEvent.mouseEnter(link);
  await waitFor(() => expect(fetched).toBe(1));
  expect(client.getQueryState(["finding", "f-hover"])).toBeDefined();
});

test("preloading a main route warms its page query without blocking on errors", async () => {
  let reads = 0;
  server.use(meHandler("viewer"), http.get("/api/compliance", () => { reads++; return HttpResponse.json({ error: "unavailable" }, { status: 503 }); }));
  const { router } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: "/compliance" });
  await waitFor(() => expect(reads).toBeGreaterThan(0));
  expect(router.state.location.pathname).toBe("/settings");
  await router.navigate({ to: "/compliance" });
  expect(router.state.location.pathname).toBe("/compliance");
});

test.each([
  ["/home", "/api/findings/summary", ["finding-summary"]],
  ["/investigate/findings", "/api/findings/summary", ["finding-summary"]],
  ["/decisions", "/api/queue", ["queue", "list", "", ""]],
  ["/compliance", "/api/compliance", ["compliance"]],
  ["/investigate/drift", "/api/drift/view", ["drift-view", "/api/drift/view?since=24h&limit=50"]],
  ["/investigate/assets", "/api/assets/facets", ["asset-facets", "resource"]],
  ["/investigate/identity", "/api/identity/summary", ["identity-census"]],
  ["/investigate/dspm", "/api/dspm/summary", ["dspm-summary"]],
  ["/investigate/cost", "/api/cost/summary", ["cost-summary"]],
])("preloading %s warms its primary cache", async (path, endpoint, key) => {
  server.use(meHandler("viewer"), http.get(endpoint, () => HttpResponse.json({ warmed: true })));
  const { router, client } = renderApp("/settings?sub=appearance");
  await screen.findByTitle(/@example\.com$/);
  await router.preloadRoute({ to: path });
  await waitFor(() => expect(client.getQueryData(key)).toEqual({ warmed: true }));
  expect(router.state.location.pathname).toBe("/settings");
});
