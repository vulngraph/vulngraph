import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

test("the active sidebar section is marked aria-current and the others aren't", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([])),
  );

  renderApp("/settings?sub=connectors");

  const connectorsLink = await screen.findByRole("link", { name: /Connectors/ });
  expect(connectorsLink).toHaveAttribute("aria-current", "page");

  const alertsLink = screen.getByRole("link", { name: /Alerts/ });
  expect(alertsLink).not.toHaveAttribute("aria-current");
});

test("switching ?sub renders the matching section, not a stale or blank one", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/alerts/channels", () => HttpResponse.json({ channels: [] })),
  );

  renderApp("/settings?sub=connectors");
  expect(await screen.findByText("No connectors configured.")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: /Alerts/ })).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("link", { name: /Alerts/ }));

  expect(await screen.findByRole("heading", { name: /Alerts/ })).toBeInTheDocument();
  expect(screen.queryByText("No connectors configured.")).not.toBeInTheDocument();
});

test("a viewer is told admin access is required", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/suppressions", () => HttpResponse.json([])),
    http.get("/api/keys", () => HttpResponse.json([])),
  );

  renderApp("/settings?sub=users");

  // Viewer sees "Admin access required" on the users section.
  const adminMsgs = await screen.findAllByText(/Admin access required/);
  expect(adminMsgs.length).toBeGreaterThan(0);
  expect(screen.queryByRole("button", { name: "Create user" })).not.toBeInTheDocument();
});

test("an admin can create a user", async () => {
  let body: { email?: string; role?: string } | null = null;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/suppressions", () => HttpResponse.json([])),
    http.get("/api/keys", () => HttpResponse.json([])),
    http.get("/api/users", () => HttpResponse.json({ items: [{ id: "u1", email: "admin@example.com", role: "admin", totp_enabled: true, created_at: "2026-06-10T00:00:00Z" }] })),
    http.post("/api/users", async ({ request }) => {
      body = (await request.json()) as typeof body;
      return HttpResponse.json({ id: "u9", email: body?.email, role: body?.role }, { status: 201 });
    }),
  );

  renderApp("/settings?sub=users");

  // The existing users are listed alongside the create form.
  expect(await screen.findByText("admin@example.com")).toBeInTheDocument();
  fireEvent.change(await screen.findByLabelText("Email"), { target: { value: "new@example.com" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "hunter2hunter2" } });
  fireEvent.change(screen.getByLabelText("Role"), { target: { value: "analyst" } });
  fireEvent.click(screen.getByRole("button", { name: "Create user" }));

  await waitFor(() => expect(body).toEqual({ email: "new@example.com", password: "hunter2hunter2", role: "analyst" }));
  expect(await screen.findByText(/User created/)).toBeInTheDocument();
});

// A ?sub= that named no section silently opened Connectors, as if that had been
// asked for; it now says so and lists the real sections.
test("an unknown section is named, not replaced by Connectors", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([])));
  renderApp("/settings?sub=nonsense");
  expect(await screen.findByText(/There is no settings section “nonsense”/)).toBeInTheDocument();
  expect(screen.queryByText("No connectors configured.")).not.toBeInTheDocument();
  expect(within(screen.getByRole("alert")).getByRole("link", { name: "Alerts" })).toBeInTheDocument();
});

// The section is "LLM Usage", but only ?sub=llmusage opened it: llm-usage and
// llm_usage, the spellings its label suggests, fell back to Connectors.
test.each(["llmusage", "llm-usage", "llm_usage", "LLM-Usage"])("?sub=%s opens LLM Usage", async (sub) => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/llm/usage", () => HttpResponse.json({ type: "/errors/internal", title: "Internal", status: 500 }, { status: 500 })),
  );
  renderApp(`/settings?sub=${sub}`);
  expect(await screen.findByRole("heading", { name: /LLM usage/ })).toBeInTheDocument();
  expect(screen.queryByText("No connectors configured.")).not.toBeInTheDocument();
});

test("each settings view has a specific page title and concise 1-line subtitle", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.get("/api/remediation/policy", () => HttpResponse.json({ suggest_threshold: 60, action_rules: {} })),
    http.get("/api/keys", () => HttpResponse.json([])),
    http.get("/api/users", () => HttpResponse.json({ items: [] })),
  );

  const { router } = renderApp("/settings?sub=policy");
  expect(await screen.findByRole("heading", { level: 1, name: "Policy & Budgets" })).toBeInTheDocument();
  expect(screen.getByText("Remediation autonomy policy, action class gates, and LLM budget usage.")).toBeInTheDocument();

  await router.navigate({ to: "/settings", search: { sub: "access" } });
  expect(await screen.findByRole("heading", { level: 1, name: "Access" })).toBeInTheDocument();
  expect(screen.getByText("User accounts, session management, and API credentials.")).toBeInTheDocument();
});

test("legacy ?sub=skills opens Knowledge & Skills directly on the Skills tab", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/notes", () => HttpResponse.json([])),
    http.get("/api/skills", () => HttpResponse.json([])),
  );
  renderApp("/settings?sub=skills");
  const tab = await screen.findByRole("tab", { name: "Skills" });
  expect(tab).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText(/Investigation procedures agents load on demand/)).toBeInTheDocument();
});

test("legacy ?sub=apikeys opens Access directly on the API Keys tab", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/keys", () => HttpResponse.json([])),
  );
  renderApp("/settings?sub=apikeys");
  const tab = await screen.findByRole("tab", { name: "API Keys" });
  expect(tab).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText(/No API keys/)).toBeInTheDocument();
});

test("legacy ?sub=appearance renders standalone view", async () => {
  server.use(meHandler("viewer"));
  renderApp("/settings?sub=appearance");
  expect(await screen.findByRole("heading", { level: 1, name: "Appearance" })).toBeInTheDocument();
});

test("legacy ?sub=suppressions renders standalone view", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/suppressions", () => HttpResponse.json([])),
  );
  renderApp("/settings?sub=suppressions");
  expect(await screen.findByRole("heading", { level: 1, name: "Suppressions" })).toBeInTheDocument();
  expect(await screen.findByText(/No suppressions/)).toBeInTheDocument();
});

test("console tab changes update the URL, including legacy links", async () => {
  server.use(meHandler("admin"), http.get("/api/keys", () => HttpResponse.json([])));
  const { router } = renderApp("/settings?sub=llmusage");
  fireEvent.click(await screen.findByRole("tab", { name: "Remediation Policy" }));
  await waitFor(() => expect(router.state.location.search).toMatchObject({ sub: "policy", tab: "policy" }));
  await router.navigate({ to: "/settings", search: { sub: "knowledge", tab: "skills" } });
  fireEvent.click(await screen.findByRole("tab", { name: "Proposals & Leads" }));
  await waitFor(() => expect(router.state.location.search).toMatchObject({ sub: "knowledge", tab: "proposals" }));
  await router.navigate({ to: "/settings", search: { sub: "access" } });
  fireEvent.click(await screen.findByRole("tab", { name: "API Keys" }));
  await waitFor(() => expect(router.state.location.search).toMatchObject({ sub: "access", tab: "apikeys" }));
});

test("the access console defaults viewers to API keys", async () => {
  server.use(meHandler("viewer"), http.get("/api/keys", () => HttpResponse.json([])));
  renderApp("/settings?sub=access");
  expect(await screen.findByRole("tab", { name: "API Keys" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText(/No API keys/)).toBeInTheDocument();
});

test.each([["alerts", "Alerts"], ["appearance", "Appearance"], ["mcp", "MCP"]])("%s settings has one page heading", async (sub, title) => {
  server.use(meHandler("viewer"), http.get("/api/alerts/channels", () => HttpResponse.json({ channels: [] })));
  renderApp(`/settings?sub=${sub}`);
  await screen.findByRole("heading", { name: title });
  expect(screen.getAllByRole("heading", { name: title })).toHaveLength(1);
});
