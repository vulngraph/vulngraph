import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const oauthOn = http.get("/api/oauth/status", () => HttpResponse.json({ enabled: true }));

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
    oauthOn,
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
    oauthOn,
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

test("with MCP OAuth off the OAuth block is not shown and its routes are not called", async () => {
  let asked = false;
  server.use(
    meHandler("admin"),
    http.get("/api/oauth/grants", () => {
      asked = true;
      return HttpResponse.json({ items: [] });
    }),
    http.get("/api/oauth/clients", () => {
      asked = true;
      return HttpResponse.json({ items: [] });
    }),
  );
  renderApp("/settings?sub=mcp");

  expect(await screen.findByText(/MCP OAuth is off on this deployment/)).toBeInTheDocument();
  expect(screen.queryByText(/With OAuth/)).toBeNull();
  expect(screen.queryByText(/only needs the URL/)).toBeNull();
  expect(screen.queryByText("Connected clients")).toBeNull();
  expect(screen.getByText("With an API key")).toBeInTheDocument();
  expect(asked).toBe(false);
});

test("with MCP OAuth on, a failed read of the connected clients is shown, not hidden", async () => {
  server.use(
    meHandler("viewer"),
    oauthOn,
    http.get("/api/oauth/grants", () =>
      HttpResponse.json({ title: "Internal Server Error", status: 500, detail: "grants read failed" }, { status: 500 }),
    ),
  );
  renderApp("/settings?sub=mcp");

  expect(await screen.findByText(/With OAuth/)).toBeInTheDocument();
  expect(await screen.findByText(/Connected clients could not be read/)).toBeInTheDocument();
});

test("a failed OAuth status read says so", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/oauth/status", () =>
      HttpResponse.json({ title: "Internal Server Error", status: 500, detail: "boom" }, { status: 500 }),
    ),
  );
  renderApp("/settings?sub=mcp");

  expect(await screen.findByText(/Could not read whether MCP OAuth is enabled/)).toBeInTheDocument();
  expect(screen.queryByText(/With OAuth/)).toBeNull();
});
