import { http, HttpResponse } from "msw";
import { act, render, screen, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterContextProvider, createMemoryHistory, createRouter } from "@tanstack/react-router";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp, testClient } from "../test/render";
import { routeTree } from "../router";
import { AssetDetailPanel } from "./AssetDetailPanel";

const assetOf = (id: string, name: string, count: number) => ({
  id, name, type: "ec2_instance", provider: "aws", region: "eu-west-1",
  graph_base_score: 10, risk_known: true, finding_count: count, max_score: count ? 80 : 0,
  last_seen: "2026-06-10T00:00:00Z", environment: "prod", environment_source: "tag:env",
});

// a-1 answers at once with one finding; a-2's findings are held, so what the
// view shows for a-2 before they land is what is under test.
function handlers(releaseA2: Promise<void>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id/changes", () => HttpResponse.json({ changes: [] })),
    http.get("/api/assets/:id/blast-radius", ({ params }) =>
      HttpResponse.json({ seed_id: params.id, max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] })),
    http.get("/api/assets/a-1", () => HttpResponse.json(assetOf("a-1", "first-host", 1))),
    http.get("/api/assets/a-2", () => HttpResponse.json(assetOf("a-2", "second-host", 0))),
    http.get("/api/findings", async ({ request }) => {
      const rid = new URL(request.url).searchParams.get("resource_id");
      if (rid === "a-2") {
        await releaseA2;
        return HttpResponse.json({ items: [], next_cursor: "" });
      }
      return HttpResponse.json({
        items: [{ id: "f1", source: "cspm", type: "exposure", severity: "high", score: 80, score_band: "page",
          title: "First host's finding", check_id: "c1", resource_id: rid, detected_at: "2026-06-10T00:00:00Z" }],
        next_cursor: "",
      });
    }),
  );
}

function hold() {
  let release: () => void = () => {};
  const p = new Promise<void>((r) => (release = r));
  return { p, release };
}

test("the asset page never shows the previous asset's findings after a switch", async () => {
  const a2 = hold();
  handlers(a2.p);
  const { router } = renderApp("/investigate/assets/a-1");
  expect(await screen.findByText("First host's finding")).toBeInTheDocument();

  await act(() => router.navigate({ to: "/investigate/assets/$id", params: { id: "a-2" } }));
  expect(await screen.findByRole("heading", { name: "second-host" })).toBeInTheDocument();
  expect(screen.queryByText("First host's finding")).not.toBeInTheDocument();

  a2.release();
  await waitFor(() => expect(screen.queryByText("First host's finding")).not.toBeInTheDocument());
});

test("the asset panel never shows the previous asset's findings after a switch", async () => {
  const a2 = hold();
  handlers(a2.p);
  const client = testClient();
  const router = createRouter({ routeTree, context: { queryClient: client }, history: createMemoryHistory({ initialEntries: ["/login"] }) });
  const panel = (id: string) => (
    <QueryClientProvider client={client}>
      <RouterContextProvider router={router}>
        <AssetDetailPanel assetId={id} onClose={() => {}} />
      </RouterContextProvider>
    </QueryClientProvider>
  );
  const { rerender } = render(panel("a-1"));
  // The findings disclosure is collapsed; its summary carries the count.
  expect(await screen.findByText("1 finding · worst 80")).toBeInTheDocument();

  rerender(panel("a-2"));
  expect(await screen.findByText("second-host")).toBeInTheDocument();
  expect(screen.queryByText(/worst 80/)).not.toBeInTheDocument();
  expect(screen.queryByText("First host's finding")).not.toBeInTheDocument();
  a2.release();
});
