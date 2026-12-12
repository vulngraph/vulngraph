import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

test("the shown client configs include an Authorization header for the auth-gated endpoint", async () => {
  server.use(meHandler("viewer"));

  renderApp("/settings?sub=mcp");

  const snippets = await screen.findAllByText(/Authorization/);
  expect(snippets.length).toBeGreaterThan(0);
  expect(screen.getAllByText(/Bearer <your API key>/).length).toBeGreaterThan(0);
});

test("the tool count is not a literal claim of a total", async () => {
  server.use(meHandler("viewer"));

  renderApp("/settings?sub=mcp");

  await screen.findByText("Available tools");
  expect(screen.queryByText(/Available tools \(\d+\)/)).not.toBeInTheDocument();
});

test("an admin sees the client registry and removes a client", async () => {
  let deleted = "";
  server.use(
    meHandler("admin"),
    http.get("/api/oauth/grants", () => HttpResponse.json({ items: [] })),
    http.get("/api/oauth/clients", () =>
      HttpResponse.json({
        items: [
          {
            id: "vgc_junk",
            client_name: "Junk",
            redirect_uris: ["https://junk.example/cb"],
            created_at: "2026-12-12T00:00:00Z",
            live_grants: 0,
            pending_requests: 3,
          },
        ],
      }),
    ),
    http.delete("/api/oauth/clients/:id", ({ params }) => {
      deleted = String(params.id);
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderApp("/settings?sub=mcp");

  expect(await screen.findByText("Registered clients (1)")).toBeInTheDocument();
  expect(screen.getByText("https://junk.example/cb")).toBeInTheDocument();
  expect(screen.getByText(/0 connected · 3 pending/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "remove" }));
  fireEvent.click(await screen.findByRole("button", { name: /Confirm remove/ }));
  await waitFor(() => expect(deleted).toBe("vgc_junk"));
});

test("a non-admin is not shown the client registry", async () => {
  let asked = false;
  server.use(
    meHandler("analyst"),
    http.get("/api/oauth/grants", () => HttpResponse.json({ items: [] })),
    http.get("/api/oauth/clients", () => {
      asked = true;
      return HttpResponse.json({ items: [] });
    }),
  );
  renderApp("/settings?sub=mcp");

  await screen.findByText("Connected clients");
  expect(screen.queryByText(/Registered clients/)).toBeNull();
  expect(asked).toBe(false);
});
