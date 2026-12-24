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
