import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { ConnectorsSection } from "./Connectors";

const providers = [
  { type: "gcp_org", required: "parent", value: "organizations/123", guide: "Onboard a GCP organization or folder", module: "deploy/terraform/gcp-org", doc: "docs/onboarding-gcp-org.md", button: "Projects", plural: "projects", singular: "project", member: "example-project", optional: "exclude_project_patterns", optionalValue: "^sys-" },
  { type: "azure_tenant", required: "tenant_id", value: "12345678-1234-1234-1234-123456789abc", guide: "Onboard an Azure tenant", module: "deploy/terraform/azure-tenant", doc: "docs/onboarding-azure-tenant.md", button: "Subscriptions", plural: "subscriptions", singular: "subscription", member: "12345678-1234-1234-1234-123456789def", optional: "management_group_id", optionalValue: "example-group" },
] as const;

test.each(providers)("creates $type with its setup guide and config", async (p) => {
  let sent: { type: string; config: Record<string, string> } | undefined;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.post("/api/connectors", async ({ request }) => {
      sent = await request.json() as typeof sent;
      return HttpResponse.json({}, { status: 201 });
    }),
  );
  renderWithClient(<ConnectorsSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: p.type } });
  expect(screen.getByText(p.guide)).toBeInTheDocument();
  expect(screen.getByText(p.module)).toBeInTheDocument();
  expect(screen.getByText(p.doc)).toBeInTheDocument();
  expect(screen.getByText("workload_identity_oidc")).toBeInTheDocument();
  expect(screen.queryByLabelText("change_event_secret (optional)")).not.toBeInTheDocument();
  if (p.type === "azure_tenant") {
    expect(screen.getByLabelText("client_certificate_password (optional)")).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("client_certificate_pem (optional)").tagName).toBe("TEXTAREA");
  } else {
    expect(screen.getByLabelText("service_account_json (optional)").tagName).toBe("TEXTAREA");
  }
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "cloud" } });
  fireEvent.change(screen.getByLabelText(p.required), { target: { value: p.value } });
  fireEvent.change(screen.getByLabelText(`${p.optional} (optional)`), { target: { value: p.optionalValue } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(sent).toBeDefined());
  expect(sent?.type).toBe(p.type);
  expect(sent?.config).toEqual({ [p.required]: p.value, [p.optional]: p.optionalValue });
});

test.each(providers)("lists and tests $type members", async (p) => {
  const org = { id: "o1", type: p.type, name: "cloud", enabled: true, sync_status: "ok", stale: false, partially_stale: false, health: "ok", mode: "read_only" };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([org])),
    http.get("/api/connectors/o1/org-accounts", () => HttpResponse.json({ discovery_known: true, discovered_at: null, reason: "", accounts: [{ account_id: p.member, name: "Member name", status: "active", child: { enabled: true, sync_status: "ok", stale: false, health: "ok" } }] })),
    http.post("/api/connectors/o1/test", () => HttpResponse.json({ hub_ok: true, hub_identity: "identity", list_ran: true, list_ok: true, account_count: 1, members: [{ account_id: p.member, ok: false, cause: "reads_denied", detail: "missing read permission" }] })),
  );
  renderWithClient(<ConnectorsSection />);
  fireEvent.click(await screen.findByRole("button", { name: p.button }));
  expect(await screen.findByText("Member name")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: `Hide ${p.plural}` })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
  expect(await screen.findByText(`Listed 1 ${p.plural}`)).toBeInTheDocument();
  expect(screen.getByText(`Probe ${p.singular} ${p.member} — reads_denied`)).toBeInTheDocument();
  expect(screen.getByText("missing read permission")).toBeInTheDocument();
});
