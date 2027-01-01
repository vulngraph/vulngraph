import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { renderApp } from "../test/render";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";

function dataHandlers() {
  return [
    http.get("/api/connectors", () => HttpResponse.json([
      { id: "a", name: "Cloud A", type: "aws", enabled: true, environment: "prod" },
      { id: "b", name: "Cloud B", type: "gcp", enabled: true, environment: "", account_environments: { x: "dev" } },
      { id: "c", name: "Disabled", type: "azure", enabled: false },
      { id: "d", name: "Other", type: "github", enabled: true },
    ])),
    http.get("/api/settings/ownership", () => HttpResponse.json({ env_tag_keys: ["owner"], tag_keys: ["team"], aliases: [{ canonical: "ops", aliases: ["operations"] }] })),
    http.get("/api/settings/ownership/suggestions", () => HttpResponse.json({ items: [{ key: "managed_by", assets: 2 }], truncated: false })),
    http.get("/api/findings/summary", () => HttpResponse.json({ by_owner: { ops: 6, unowned: 2, not_enriched: 4 }, owner_config_known: true })),
    http.get("/api/assets/kubernetes-coverage", () => HttpResponse.json({ total: 4, uncovered: 1, truncated: true, clusters: [] })),
    http.get("/api/notes/gaps", () => HttpResponse.json({ window_days: 7, gaps: [{ subject_id: "r1" }], truncated: true, suggestions_known: false })),
  ];
}

test("shows coverage, partial counts and saves a suggested owner key without losing aliases", async () => {
  let body: unknown;
  server.use(meHandler("admin"), ...dataHandlers(), http.put("/api/settings/ownership", async ({ request }) => {
    body = await request.json();
    return HttpResponse.json({ ok: true });
  }));
  renderApp("/settings?sub=context");
  expect(await screen.findByRole("heading", { name: "Knowledge & Skills" })).toBeInTheDocument();
  const room = await screen.findByRole("heading", { name: "Estate Context" });
  const card = room.parentElement!;
  expect(await within(card).findByText("1 / 2 whole connectors declared")).toBeInTheDocument();
  expect(within(card).getByText(/Cloud B/)).toHaveTextContent("Per-account declarations may exist");
  expect(within(card).getByText("6 owned · 2 unowned · 4 not yet resolved")).toBeInTheDocument();
  expect(within(card).getAllByText("75%")).toHaveLength(2);
  expect(within(card).getByText("3 / 4 covered (read set)")).toBeInTheDocument();
  expect(within(card).getByText("At least 1 fix-location gaps · 7 days")).toBeInTheDocument();
  expect(within(card).getByRole("link", { name: /Declare environments/ })).toHaveAttribute("href", "/settings?sub=connectors");
  fireEvent.click(within(card).getByRole("button", { name: "+ Enable managed_by" }));
  await waitFor(() => expect(body).toEqual({ tag_keys: ["team", "managed_by"], aliases: [{ canonical: "ops", aliases: ["operations"] }] }));
});

test("viewers cannot change ownership or declare claims", async () => {
  server.use(meHandler("viewer"), ...dataHandlers());
  renderApp("/settings?sub=knowledge");
  await screen.findByText("1 / 2 whole connectors declared");
  expect(screen.queryByRole("button", { name: /Enable managed_by/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /Declare a claim or ground rule/ })).not.toBeInTheDocument();
});

test("failed reads are unread rather than zero; pending reads show a dash", async () => {
  server.use(meHandler("admin"),
    http.get("/api/connectors", () => new Promise<Response>(() => {})),
    http.get("/api/settings/ownership", () => HttpResponse.json({ detail: "failed" }, { status: 500 })),
    http.get("/api/findings/summary", () => HttpResponse.json({ detail: "failed" }, { status: 500 })),
    http.get("/api/assets/kubernetes-coverage", () => HttpResponse.json({ detail: "failed" }, { status: 500 })),
    http.get("/api/notes/gaps", () => HttpResponse.json({ detail: "failed" }, { status: 500 })),
  );
  renderApp("/settings?sub=context");
  const room = (await screen.findByRole("heading", { name: "Estate Context" })).parentElement!;
  expect(within(room).getAllByText("—").length).toBeGreaterThan(0);
  await waitFor(() => expect(within(room).getAllByText(/unread/).length).toBeGreaterThanOrEqual(4));
  expect(within(room).queryByText("0%")).not.toBeInTheDocument();
});

test("a failed ownership refresh cannot overwrite the saved settings", async () => {
  let reads = 0;
  let puts = 0;
  server.use(meHandler("admin"),
    http.get("/api/settings/ownership", () => ++reads === 1
      ? HttpResponse.json({ env_tag_keys: ["owner"], tag_keys: [], aliases: [] })
      : HttpResponse.json({ detail: "refresh failed" }, { status: 500 })),
    http.put("/api/settings/ownership", () => { puts++; return HttpResponse.json({}); }),
    ...dataHandlers(),
  );
  renderApp("/settings?sub=knowledge");
  fireEvent.click(await screen.findByRole("button", { name: "+ Enable managed_by" }));
  expect(await screen.findByText(/Could not save: refresh failed/)).toBeInTheDocument();
  expect(puts).toBe(0);
});

test("claim count says when more pages exist and the declare shortcut opens the declared tab", async () => {
  server.use(meHandler("admin"), ...dataHandlers(),
    http.get("/api/notes", () => HttpResponse.json([{ id: "a", status: "confirmed", relation: "ground_rule", value: { text: "Review changes" }, subject_kind: "estate", subject_id: "", audience: [], author: "operator", created_at: "2026-01-01T00:00:00Z" }], { headers: { "X-Next-Cursor": "next" } })),
    http.get("/api/skills", () => HttpResponse.json([])),
  );
  renderApp("/settings?sub=skills");
  expect(await screen.findByText("At least 1 declared claims")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: /Declare a claim or ground rule/ }));
  expect(await screen.findByRole("tab", { name: "Declared" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByRole("heading", { name: "Declare a claim" })).toBeInTheDocument();
});
