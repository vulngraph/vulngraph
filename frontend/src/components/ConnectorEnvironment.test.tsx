import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { ConnectorsSection } from "../routes/Connectors";
import { parseAccountLines } from "./ConnectorEnvironment";

const conn = {
  id: "c1",
  type: "aws",
  name: "acme",
  enabled: true,
  sync_status: "ok",
  last_success_at: "2026-06-10T00:00:00Z",
  stale: false,
  partially_stale: false,
  health: "ok",
  mode: "read_only",
  disk_scan_mode: "off",
  environment: "staging",
  account_environments: { "123456789012": "prod" },
};

test("parseAccountLines reads account=environment lines and names the bad one", () => {
  expect(parseAccountLines("123456789012=prod\n\n# comment\nacme-dev=dev")).toEqual({
    accounts: { "123456789012": "prod", "acme-dev": "dev" },
  });
  expect(parseAccountLines("123456789012=production").error).toMatch(/Line 1: "production" is not prod, staging or dev/);
  expect(parseAccountLines("ok=dev\nnot an account=prod").error).toMatch(/Line 2/);
});

test("everyone sees the declaration; a viewer cannot change it", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([conn])));
  renderWithClient(<ConnectorsSection />);
  expect(await screen.findByText("staging, 1 account declared")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Declare environment" })).not.toBeInTheDocument();
});

test("an undeclared connector says unknown is treated as production", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([{ ...conn, environment: "", account_environments: {} }])));
  renderWithClient(<ConnectorsSection />);
  expect(await screen.findByText("not declared")).toBeInTheDocument();
  expect(screen.getByText(/read as unknown, which is treated as production/)).toBeInTheDocument();
});

test("an admin saves the whole declaration", async () => {
  let body: unknown;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([conn])),
    http.put("/api/connectors/c1/environment", async ({ request }) => {
      body = await request.json();
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderWithClient(<ConnectorsSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Declare environment" }));
  fireEvent.change(screen.getByLabelText("Whole connector"), { target: { value: "dev" } });
  fireEvent.change(screen.getByLabelText("Per account"), { target: { value: "123456789012=prod\n210987654321=staging" } });
  fireEvent.click(screen.getByRole("button", { name: "Save environment" }));
  await waitFor(() =>
    expect(body).toEqual({ environment: "dev", account_environments: { "123456789012": "prod", "210987654321": "staging" } }),
  );
});

test("a malformed account line blocks the save", async () => {
  server.use(meHandler("admin"), http.get("/api/connectors", () => HttpResponse.json([conn])));
  renderWithClient(<ConnectorsSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Declare environment" }));
  fireEvent.change(screen.getByLabelText("Per account"), { target: { value: "123456789012=live" } });
  expect(screen.getByText(/"live" is not prod, staging or dev/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save environment" })).toBeDisabled();
});
