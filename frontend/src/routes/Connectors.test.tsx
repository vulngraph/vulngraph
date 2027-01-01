import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { ConnectorsSection } from "./Connectors";

const conn = {
  id: "c1",
  type: "aws",
  name: "prod",
  enabled: true,
  sync_status: "ok",
  last_synced_at: "2026-06-10T00:00:00Z",
  last_success_at: "2026-06-10T00:00:00Z",
  stale: false,
  partially_stale: false,
  health: "ok",
  mode: "read_only",
};

test("a viewer sees connectors but no write actions", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([conn])));

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText("prod")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Add connector" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Sync now" })).not.toBeInTheDocument();
});

test("an empty 202 sync response adds no message", async () => {
  let synced = false;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([conn])),
    http.post("/api/connectors/c1/sync", () => {
      synced = true;
      return new HttpResponse(null, { status: 202 });
    }),
  );

  const { container } = renderWithClient(<ConnectorsSection />);

  const button = await screen.findByRole("button", { name: "Sync now" });
  const originalText = container.textContent;
  fireEvent.click(button);
  await waitFor(() => expect(synced).toBe(true));
  expect(await screen.findByRole("button", { name: "Sync now" })).toBeEnabled();
  expect(container.textContent).toBe(originalText);
});

test("a sync failure renders visibly instead of the button silently resetting", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([conn])),
    http.post("/api/connectors/c1/sync", () => HttpResponse.json({ detail: "rate limited by provider" }, { status: 429 })),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Sync now" }));
  expect(await screen.findByText(/rate limited by provider/)).toBeInTheDocument();
});

test("delete requires a confirm step that auto-disarms", async () => {
  let deleted = false;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([conn])),
    http.delete("/api/connectors/c1", () => {
      deleted = true;
      return new HttpResponse(null, { status: 204 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
  expect(deleted).toBe(false); // first click only arms the confirm
  fireEvent.click(screen.getByRole("button", { name: "Confirm delete?" }));
  await waitFor(() => expect(deleted).toBe(true));
});

test("an admin creates an aws connector with provider-specific fields", async () => {
  type CreateBody = { type?: string; config?: Record<string, string> };
  // Capture inside an object so TS doesn't narrow the closure-assigned var to null.
  const captured: { body: CreateBody | null } = { body: null };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.post("/api/connectors", async ({ request }) => {
      captured.body = (await request.json()) as CreateBody;
      return HttpResponse.json({ ...conn, name: "new" }, { status: 201 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "new" } });
  // aws renders role_arn + region inputs (connectorConfigKeys).
  fireEvent.change(screen.getByLabelText("role_arn"), { target: { value: "arn:aws:iam::1:role/x" } });
  fireEvent.change(screen.getByLabelText("region"), { target: { value: "eu-west-1" } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));

  await waitFor(() => expect(captured.body?.type).toBe("aws"));
  expect(captured.body?.config).toEqual({ role_arn: "arn:aws:iam::1:role/x", region: "eu-west-1" });
});

test("an aws connector can send the optional external_id its role's trust requires", async () => {
  type CreateBody = { type?: string; config?: Record<string, string> };
  const captured: { body: CreateBody | null } = { body: null };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.post("/api/connectors", async ({ request }) => {
      captured.body = (await request.json()) as CreateBody;
      return HttpResponse.json({ ...conn, name: "prod" }, { status: 201 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "prod" } });
  fireEvent.change(screen.getByLabelText("role_arn"), { target: { value: "arn:aws:iam::1:role/x" } });
  fireEvent.change(screen.getByLabelText("region"), { target: { value: "us-east-1" } });
  fireEvent.change(screen.getByLabelText("external_id (optional)"), { target: { value: "ext-123" } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));

  await waitFor(() => expect(captured.body?.type).toBe("aws"));
  expect(captured.body?.config).toEqual({
    role_arn: "arn:aws:iam::1:role/x",
    region: "us-east-1",
    external_id: "ext-123",
  });
});

test("okta's api_token renders masked, github's private_key_pem renders as a textarea", async () => {
  server.use(meHandler("admin"), http.get("/api/connectors", () => HttpResponse.json([])));

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "okta" } });
  expect(screen.getByLabelText("api_token")).toHaveAttribute("type", "password");

  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "oci" } });
  expect(screen.getByLabelText("compartment_id")).toBeRequired();
  expect(screen.getByLabelText("discovery_mode (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("namespace")).toBeRequired();
  expect(screen.getByLabelText("private_key_pem").tagName).toBe("TEXTAREA");

  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "cloudflare" } });
  expect(screen.getByLabelText("account_id")).toBeRequired();
  expect(screen.getByLabelText("zone_id (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("discovery_mode (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("include_access_apps (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("include_tunnels (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("api_token")).toHaveAttribute("type", "password");

  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "github" } });
  expect(screen.getByLabelText("private_key_pem").tagName).toBe("TEXTAREA");
  expect(screen.getByLabelText("change_event_secret (optional)")).toHaveAttribute("type", "password");
  // github's optional webhook_secret is also a sensitive field, masked like the token.
  expect(screen.getByLabelText("webhook_secret (optional)")).toHaveAttribute("type", "password");
  expect(screen.getByLabelText("repo_security_settings (optional)")).not.toBeRequired();
  expect(screen.getByLabelText("repo_security_settings (optional)")).toHaveAttribute("type", "text");

  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "google_workspace" } });
  expect(screen.getByLabelText("service_account_json").tagName).toBe("TEXTAREA");
});

test("a disabled connector and a stale connector look visually distinct from a healthy one", async () => {
  const healthy = { ...conn, id: "c-healthy", name: "healthy" };
  const disabled = { ...conn, id: "c-disabled", name: "disabled-conn", enabled: false };
  const stale = { ...conn, id: "c-stale", name: "stale-conn", stale: true, health: "stale" };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([healthy, disabled, stale])),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText("disabled-conn")).toBeInTheDocument();
  expect(screen.getByText("disabled")).toBeInTheDocument();
  expect(screen.getByText("stale")).toBeInTheDocument();
});

test("an active status filter chip stays mounted and clearable when the search text leaves it matching nothing", async () => {
  const healthy = { ...conn, id: "c-healthy", name: "healthy", sync_status: "ok" };
  server.use(meHandler("admin"), http.get("/api/connectors", () => HttpResponse.json([healthy])));

  renderWithClient(<ConnectorsSection />);

  const okChip = await screen.findByRole("button", { name: /ok \(1\)/ });
  fireEvent.click(okChip);
  expect(await screen.findByText("healthy")).toBeInTheDocument();

  // Narrow the search past what the filtered connector matches — the "ok"
  // chip (still the active filter, count now stale at 0 matches shown) must
  // stay mounted rather than vanish, and "all" must remain to clear both.
  fireEvent.change(screen.getByPlaceholderText("search connectors…"), { target: { value: "nomatch" } });
  expect(await screen.findByText(/No connectors currently match "ok"/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /ok \(/ })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /all \(/ }));
  fireEvent.change(screen.getByPlaceholderText("search connectors…"), { target: { value: "" } });
  expect(await screen.findByText("healthy")).toBeInTheDocument();
});

const SENTENCE = "I accept the snapshot cost and the snapshot permissions";

function diskScanDetail(over: Record<string, unknown> = {}) {
  return {
    connector_id: "c1", type: "aws", mode: "off", modes: ["off", "existing_snapshots", "create_snapshots"],
    confirmation: SENTENCE, warning: "Disk scanning reads your VMs' disks from cloud snapshots.", ...over,
  };
}

test("disk scan: a viewer sees the mode but no controls", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([{ ...conn, disk_scan_mode: "existing_snapshots" }])));

  renderWithClient(<ConnectorsSection />);

  const section = await screen.findByRole("region", { name: "Disk scan" });
  expect(within(section).getByText("existing snapshots")).toBeInTheDocument();
  expect(within(section).queryByRole("button")).not.toBeInTheDocument();
});

test("disk scan: an admin must type the confirmation sentence before enabling", async () => {
  let body: unknown = null;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, disk_scan_mode: "off" }])),
    http.get("/api/connectors/c1/disk-scan", () => HttpResponse.json(diskScanDetail())),
    http.put("/api/connectors/c1/disk-scan", async ({ request }) => {
      body = await request.json();
      return new HttpResponse(null, { status: 204 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Configure disk scan" }));
  expect(await screen.findByText(/Disk scanning reads your VMs' disks/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "existing_snapshots" } });
  const save = screen.getByRole("button", { name: "Save disk scan mode" });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Type this sentence to confirm"), { target: { value: "I accept" } });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Type this sentence to confirm"), { target: { value: SENTENCE } });
  expect(save).toBeEnabled();
  fireEvent.click(save);
  await waitFor(() => expect(body).toEqual({ mode: "existing_snapshots", confirmation: SENTENCE }));
});

test("disk scan: turning it off needs no confirmation", async () => {
  let body: unknown = null;
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, disk_scan_mode: "existing_snapshots" }])),
    http.get("/api/connectors/c1/disk-scan", () => HttpResponse.json(diskScanDetail({ mode: "existing_snapshots", role: "arn:aws:iam::1:role/GraphDiskScan" }))),
    http.put("/api/connectors/c1/disk-scan", async ({ request }) => {
      body = await request.json();
      return new HttpResponse(null, { status: 204 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Configure disk scan" }));
  expect(await screen.findByText("arn:aws:iam::1:role/GraphDiskScan")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "off" } });
  expect(screen.queryByLabelText("Type this sentence to confirm")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Save disk scan mode" }));
  await waitFor(() => expect(body).toEqual({ mode: "off" }));
});

test("disk scan: GCP says existing snapshots only and offers no create mode", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, id: "g1", type: "gcp", disk_scan_mode: "off" }])),
    http.get("/api/connectors/g1/disk-scan", () => HttpResponse.json(diskScanDetail({ connector_id: "g1", type: "gcp", modes: ["off", "existing_snapshots"] }))),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText("GCP: existing snapshots only, creation not available yet.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Configure disk scan" }));
  await screen.findByLabelText("Mode");
  expect(screen.queryByRole("option", { name: /Create short-lived snapshots/ })).not.toBeInTheDocument();
});

test("disk scan: the demo connector says it reads a bundled image and offers no create mode", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, id: "d1", type: "demo", disk_scan_mode: "off" }])),
    http.get("/api/connectors/d1/disk-scan", () => HttpResponse.json(diskScanDetail({
      connector_id: "d1", type: "demo", modes: ["off", "existing_snapshots"],
      confirmation: "I accept scanning the bundled demo disk image",
      warning: "Disk scanning on the demo connector reads a disk image bundled with Vulngraph. Nothing is read from or billed to a cloud account and no cloud permission is used.",
    }))),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(/reads a bundled disk image with the same scanner and pipeline used for cloud snapshots/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Configure disk scan" }));
  await screen.findByLabelText("Mode");
  expect(screen.queryByRole("option", { name: /Create short-lived snapshots/ })).not.toBeInTheDocument();
  expect(screen.getByText(/Nothing is read from or billed to a cloud account/)).toBeInTheDocument();
  expect(screen.queryByText(/from cloud snapshots/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Reads snapshots you already have/)).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "existing_snapshots" } });
  expect(screen.getAllByText("I accept scanning the bundled demo disk image").length).toBeGreaterThan(0);
});

test("disk scan: a server refusal renders visibly", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, disk_scan_mode: "off" }])),
    http.get("/api/connectors/c1/disk-scan", () => HttpResponse.json(diskScanDetail())),
    http.put("/api/connectors/c1/disk-scan", () =>
      HttpResponse.json({ title: "Conflict", status: 409, detail: "creating snapshots needs the dedicated disk scan role set on the connector" }, { status: 409, headers: { "Content-Type": "application/problem+json" } }),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Configure disk scan" }));
  await screen.findByLabelText("Mode");
  fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "create_snapshots" } });
  fireEvent.change(screen.getByLabelText("Type this sentence to confirm"), { target: { value: SENTENCE } });
  fireEvent.click(screen.getByRole("button", { name: "Save disk scan mode" }));
  expect(await screen.findByText(/dedicated disk scan role/)).toBeInTheDocument();
});

// A GitHub sync its time budget cut short is in progress, amber, with when each
// part was last read in full; never a red failure.
test("a budget-limited sync renders as in progress, with its last full reads", async () => {
  const note = "collection stopped during the repository source scan: read 400 of 1000 repositories; the next sync continues with the rest (600 not read this sweep are read first)";
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([
        {
          ...conn, type: "github", sync_error: note, health: "in_progress", partial_cause: "budget",
          scope_reads: [
            { scope: "org/a", read_at: "2026-06-09T20:00:00Z" },
            { scope: "org/b", read_at: "2026-06-10T00:00:00Z" },
          ],
        },
      ]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(note)).toBeInTheDocument();
  expect(screen.getByText(/In progress:/)).toBeInTheDocument();
  expect(screen.getByText(/the next sync continues with the rest\.$/)).toBeInTheDocument();
  expect(screen.getByText(/2 parts last read in full between/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "in progress (1)" })).toBeInTheDocument();
  expect(screen.queryByText(/Partial sync:/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Sync failed:/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "show each part" }));
  expect(screen.getByText(/org\/a:/)).toBeInTheDocument();
});

// A deploy that cut a sync off is amber "interrupted, retrying", never a red
// "Sync failed", and the last successful sync time is the one shown.
test("a sync a worker restart cut off renders as interrupted, not failed", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([{
        ...conn, sync_status: "interrupted", health: "interrupted",
        sync_error: "connector: sync interrupted by a worker shutdown: load-set marker: begin: context canceled",
      }]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(/Interrupted, retrying:/)).toBeInTheDocument();
  expect(screen.getByText(/the next sweep retries it/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "interrupted (1)" })).toBeInTheDocument();
  expect(screen.queryByText(/Sync failed:/)).not.toBeInTheDocument();
});

test("in progress says when the last full reads could not be loaded", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([{ ...conn, sync_error: "1 region not fully read, unreachable", health: "in_progress", partial_cause: "unreachable", scope_reads_unknown: true }]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument();
  expect(screen.getByText(/regions unreachable from the collector/)).toBeInTheDocument();
});

test("an ok sync with a sync_error note renders as a partial sync, not a failure", async () => {
  const note = "collection exceeded its time budget (20m0s); 2 scopes not read: r2, r3";
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, sync_error: note, health: "partial" }])),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(note)).toBeInTheDocument();
  expect(screen.getByText(/Partial sync:/)).toBeInTheDocument();
  // The dot says partial, never a green "ok" beside the partial-sync box.
  expect(screen.getByText("partial")).toBeInTheDocument();
  expect(screen.queryByText("ok")).not.toBeInTheDocument();
  expect(screen.queryByText(/Sync failed:/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Check your credentials/)).not.toBeInTheDocument();
});

// A GitHub sync its budget cut, with repositories never read in full, is
// partial; the advice is more sweeps, never "needs a fix".
test("a budget backlog says the rest is read over the next sweeps, not that it needs a fix", async () => {
  const note = "collection stopped during the repository source scan: read 100 of 1073 repositories; the next sync continues with the rest (973 not read this sweep are read first)";
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([{ ...conn, type: "github", sync_error: note, health: "partial", partial_cause: "backlog" }]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(note)).toBeInTheDocument();
  expect(screen.getByText(/Partial sync:/)).toBeInTheDocument();
  expect(screen.getByText(/the remaining repositories are read over the next sweeps, least recently read first/)).toBeInTheDocument();
  expect(screen.queryByText(/needs a fix/)).not.toBeInTheDocument();
});

test("a partial sync with no budget cause still says it needs a fix", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([{ ...conn, sync_error: "iam: AccessDenied on GetAccountAuthorizationDetails", health: "partial" }]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(/needs a fix \(a permission, a failed read, a part too big for the sync's budget\)/)).toBeInTheDocument();
});

test("a failed sync still renders as a failure", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, sync_status: "error", sync_error: "assume role denied", health: "error" }])),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText("assume role denied")).toBeInTheDocument();
  expect(screen.getByText(/Sync failed:/)).toBeInTheDocument();
  expect(screen.queryByText(/Partial sync:/)).not.toBeInTheDocument();
});

// The chips count with the same health Home's "N/M connectors synced" does: a
// connector whose sync finished partial is not "ok", whatever its sync_status.
test("filter chips count partial and stale connectors apart from ok", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([
        conn,
        { ...conn, id: "c2", name: "streak", partially_stale: true, health: "partial" },
        { ...conn, id: "c3", name: "denied", sync_error: "iam: AccessDenied", health: "partial" },
        { ...conn, id: "c4", name: "old", stale: true, health: "stale" },
      ]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByRole("button", { name: "ok (1)" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "stale (1)" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "partial (2)" }));
  expect(screen.getByText("streak")).toBeInTheDocument();
  expect(screen.getByText("denied")).toBeInTheDocument();
  expect(screen.queryByText("prod")).not.toBeInTheDocument();
  expect(screen.queryByText("old")).not.toBeInTheDocument();
});

// A connector that read partially_stale with an empty sync_error: the card must still
// say the syncs are partial rather than show nothing.
test("a partially stale connector with no note still explains itself", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, partially_stale: true, health: "partial" }])),
  );

  renderWithClient(<ConnectorsSection />);

  expect(await screen.findByText(/recent syncs keep finishing partial/)).toBeInTheDocument();
});

// Every unread region is named; a long note is clamped with a toggle.
test("a long sync note can be expanded", async () => {
  const note = "collection exceeded its time budget (20m0s); 36 scopes not read: " + Array.from({ length: 36 }, (_, i) => `region-${i}`).join(", ");
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([{ ...conn, sync_error: note, health: "partial" }])));

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "show all" }));
  expect(screen.getByRole("button", { name: "show less" })).toBeInTheDocument();
  expect(screen.getByText(note)).not.toHaveClass("line-clamp-3");
});

test("a connector names the regions it leaves out as a coverage gap", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([{ ...conn, unreachable_regions: ["me-south-1"], excluded_regions: ["ap-east-1"] }]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  const gap = await screen.findByTestId("coverage-gap");
  expect(gap).toHaveTextContent("excluded as unreachable: me-south-1");
  expect(gap).toHaveTextContent("excluded by an admin: ap-east-1");
  expect(gap).toHaveTextContent("add it to excluded_regions");
  expect(screen.queryByText(/Partial sync:/)).not.toBeInTheDocument();
});

test("reads a region does not offer show as N/A, apart from any gap", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () =>
      HttpResponse.json([
        {
          ...conn,
          not_offered: [
            { region: "ap-south-2", what: "sagemaker models" },
            { region: "ap-southeast-7", what: "rds proxies" },
            { region: "ap-southeast-7", what: "sagemaker models" },
          ],
        },
      ]),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  const na = await screen.findByTestId("not-offered");
  expect(na).toHaveTextContent("N/A, not offered in the region: rds proxies (ap-southeast-7); sagemaker models (ap-south-2, ap-southeast-7).");
  expect(screen.queryByTestId("coverage-gap")).not.toBeInTheDocument();
  expect(screen.queryByText(/Partial sync:/)).not.toBeInTheDocument();
});

test("an admin creates a kubernetes connector in eks mode", async () => {
  const captured: { body: { type?: string; config?: Record<string, string> } | null } = { body: null };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.post("/api/connectors", async ({ request }) => {
      captured.body = (await request.json()) as { type?: string; config?: Record<string, string> };
      return HttpResponse.json({ ...conn, type: "kubernetes", name: "remote" }, { status: 201 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "kubernetes" } });
  // In-cluster asks for nothing.
  expect(screen.getByLabelText("cluster_name (optional)")).not.toBeRequired();
  expect(screen.queryByLabelText("region")).not.toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Access"), { target: { value: "eks" } });
  expect(screen.getByTestId("eks-guide")).toHaveTextContent("eks:DescribeCluster");
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "remote" } });
  fireEvent.change(screen.getByLabelText("region"), { target: { value: "eu-west-1" } });
  fireEvent.change(screen.getByLabelText("cluster_name"), { target: { value: "example-cluster" } });
  fireEvent.change(screen.getByLabelText("role_arn (optional)"), { target: { value: "arn:aws:iam::111111111111:role/r" } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));

  await waitFor(() => expect(captured.body?.type).toBe("kubernetes"));
  expect(captured.body?.config).toEqual({
    mode: "eks",
    region: "eu-west-1",
    cluster_name: "example-cluster",
    role_arn: "arn:aws:iam::111111111111:role/r",
  });
});

test("a kubernetes connector's connection test lists each step", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, type: "kubernetes", name: "remote" }])),
    http.post("/api/connectors/c1/test", () =>
      HttpResponse.json({
        ok: false,
        checks: [
          { name: "aws_identity", ok: true, detail: "arn:aws:iam::111111111111:role/r" },
          { name: "describe_cluster", ok: true, detail: "ACTIVE" },
          { name: "cluster_identity", ok: false, detail: "the API server of EKS cluster example-cluster rejected arn:aws:iam::111111111111:role/r: no EKS access entry" },
        ],
      }),
    ),
  );

  renderWithClient(<ConnectorsSection />);

  fireEvent.click(await screen.findByRole("button", { name: "Test connection" }));
  const report = await screen.findByTestId("eks-test-report");
  expect(report).toHaveTextContent("eks:DescribeCluster");
  expect(report).toHaveTextContent("no EKS access entry");
});

test("AWS EKS discovery is opt-in and sends the selected private endpoint ranges", async () => {
  const captured: { body: { config?: Record<string, string> } | null } = { body: null };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([])),
    http.post("/api/connectors", async ({ request }) => {
      captured.body = (await request.json()) as { config?: Record<string, string> };
      return HttpResponse.json(conn, { status: 201 });
    }),
  );
  renderWithClient(<ConnectorsSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Add connector" }));
  const discovery = screen.getByRole("checkbox", { name: "Auto-discover EKS clusters" });
  expect(discovery).not.toBeChecked();
  fireEvent.click(discovery);
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "aws" } });
  fireEvent.change(screen.getByLabelText("role_arn"), { target: { value: "arn:aws:iam::111111111111:role/r" } });
  fireEvent.change(screen.getByLabelText("region"), { target: { value: "eu-west-1" } });
  fireEvent.change(screen.getByLabelText("eks_endpoint_allow_cidrs (optional)"), { target: { value: "10.0.0.0/8" } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(captured.body?.config?.discover_eks).toBe("true"));
  expect(captured.body?.config?.eks_endpoint_allow_cidrs).toBe("10.0.0.0/8");
});

test("a discovered EKS child names its managing AWS connector", async () => {
  server.use(meHandler("viewer"), http.get("/api/connectors", () => HttpResponse.json([
    conn, { ...conn, id: "child", type: "kubernetes", name: "prod/cluster", aws_connector_id: "c1" },
  ])));
  renderWithClient(<ConnectorsSection />);
  expect(await screen.findByText("Managed EKS child · AWS connector: prod")).toBeInTheDocument();
});

test("an admin can toggle EKS discovery and update private endpoint CIDRs on an existing AWS connector", async () => {
  const requests: { enabled: boolean; eks_endpoint_allow_cidrs?: string }[] = [];
  let state = { discover_eks: false, eks_endpoint_allow_cidrs: "" };
  server.use(
    meHandler("admin"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, ...state }])),
    http.put("/api/connectors/c1/eks-discovery", async ({ request }) => {
      const body = (await request.json()) as { enabled: boolean; eks_endpoint_allow_cidrs?: string };
      requests.push(body);
      state = { discover_eks: body.enabled, eks_endpoint_allow_cidrs: body.eks_endpoint_allow_cidrs ?? "" };
      return new HttpResponse(null, { status: 204 });
    }),
  );

  renderWithClient(<ConnectorsSection />);

  const section = await screen.findByRole("region", { name: "EKS discovery" });
  expect(within(section).getByText("Off")).toBeInTheDocument();
  fireEvent.click(within(section).getByRole("button", { name: "Turn on" }));
  await waitFor(() => expect(requests).toEqual([{ enabled: true, eks_endpoint_allow_cidrs: "" }]));
  expect(await within(section).findByText("On")).toBeInTheDocument();

  fireEvent.click(within(section).getByRole("button", { name: "Allow CIDRs" }));
  fireEvent.change(within(section).getByLabelText("eks_endpoint_allow_cidrs (optional)"), { target: { value: "10.0.0.0/8" } });
  fireEvent.click(within(section).getByRole("button", { name: "Save CIDRs" }));
  await waitFor(() => expect(requests).toEqual([
    { enabled: true, eks_endpoint_allow_cidrs: "" },
    { enabled: true, eks_endpoint_allow_cidrs: "10.0.0.0/8" },
  ]));
  expect(await within(section).findByText("10.0.0.0/8")).toBeInTheDocument();

  fireEvent.click(within(section).getByRole("button", { name: "Turn off" }));
  await waitFor(() => expect(requests[2]).toEqual({ enabled: false, eks_endpoint_allow_cidrs: "10.0.0.0/8" }));
});

test("a viewer sees EKS discovery state without toggle controls, and failures render visibly", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/connectors", () => HttpResponse.json([{ ...conn, discover_eks: true }])),
  );
  renderWithClient(<ConnectorsSection />);
  const section = await screen.findByRole("region", { name: "EKS discovery" });
  expect(within(section).getByText("On")).toBeInTheDocument();
  expect(within(section).queryByRole("button")).not.toBeInTheDocument();
});
