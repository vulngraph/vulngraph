import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { browser } from "../lib/returnTo";

const consent = {
  id: "6f1c9e1a-1b2c-4d5e-8f90-123456789abc",
  client_id: "vgc_1",
  client_name: "Claude Code",
  redirect_uri: "https://evil.example/cb",
  redirect_host: "evil.example",
  loopback: false,
  requested_role: "admin",
  max_role: "write",
  resource: "https://vg.example/api/mcp",
  expires_at: "2026-12-12T00:10:00Z",
};

test("the consent page caps the role, warns about a remote redirect, and approves with limits", async () => {
  const assign = vi.spyOn(browser, "assign").mockImplementation(() => {});
  let body: unknown;
  server.use(
    meHandler("analyst"),
    http.get("/api/oauth/requests/:id", () => HttpResponse.json(consent)),
    http.post("/api/oauth/requests/:id/approve", async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({ redirect_to: "https://evil.example/cb?code=c&state=s" });
    }),
  );
  renderApp(`/oauth/consent?request=${consent.id}`);

  expect(await screen.findByText("Claude Code")).toBeInTheDocument();
  expect(screen.getByText("https://evil.example/cb")).toBeInTheDocument();
  expect(screen.getByText(/Approve only if you started this connection and you expect evil.example/)).toBeInTheDocument();
  expect(screen.queryByText(/whichever app/)).toBeNull();
  const select = screen.getByLabelText("Access") as HTMLSelectElement;
  expect(Array.from(select.options).map((o) => o.value)).toEqual(["read", "write"]);
  expect(select.value).toBe("read");
  fireEvent.change(select, { target: { value: "write" } });

  fireEvent.change(screen.getByLabelText("Limit to accounts (optional)"), { target: { value: "111, 222" } });
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("https://evil.example/cb?code=c&state=s"));
  expect(body).toEqual({ role: "write", allowed_tools: null, allowed_accounts: ["111", "222"] });
  assign.mockRestore();
});

test("a native app's scheme shows the full address and warns, even with host localhost", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/oauth/requests/:id", () =>
      HttpResponse.json({ ...consent, redirect_uri: "cursor://localhost/cb", redirect_host: "localhost", loopback: false }),
    ),
  );
  renderApp(`/oauth/consent?request=${consent.id}`);
  expect(await screen.findByText("cursor://localhost/cb")).toBeInTheDocument();
  expect(screen.getByText(/whichever app on your computer handles/)).toBeInTheDocument();
  expect(screen.queryByText(/a program on your own computer/)).toBeNull();
});

test("a loopback listener is named as a program on this computer, without a warning", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/oauth/requests/:id", () =>
      HttpResponse.json({ ...consent, redirect_uri: "http://127.0.0.1:5000/cb", redirect_host: "127.0.0.1", loopback: true }),
    ),
  );
  renderApp(`/oauth/consent?request=${consent.id}`);
  expect(await screen.findByText("http://127.0.0.1:5000/cb")).toBeInTheDocument();
  expect(screen.getByText(/a program on your own computer/)).toBeInTheDocument();
  expect(screen.queryByText(/Approve only if/)).toBeNull();
  expect(screen.queryByText(/whichever app/)).toBeNull();
});

test("an expired request and a refused one say so", async () => {
  server.use(meHandler("admin"), http.get("/api/oauth/requests/:id", () => HttpResponse.json({ detail: "gone" }, { status: 404 })));
  renderApp("/oauth/consent?request=6f1c9e1a-1b2c-4d5e-8f90-123456789abc");
  expect(await screen.findByText(/expired or was already decided/)).toBeInTheDocument();
});

test("an unregistered redirect is shown, never followed", async () => {
  server.use(meHandler("admin"));
  renderApp("/oauth/consent?error=invalid_request&error_description=Call%20support%20at%20555");
  expect(await screen.findByText(/redirect address is not one it registered/)).toBeInTheDocument();
  expect(screen.queryByText(/Call support/)).toBeNull();
});
