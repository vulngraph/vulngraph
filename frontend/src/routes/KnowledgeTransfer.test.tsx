import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const listNothing = http.get("/api/notes", () => HttpResponse.json([]));

beforeEach(() => {
  URL.createObjectURL = vi.fn(() => "blob:claims");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => vi.restoreAllMocks());

async function openPage(role: "admin" | "viewer" = "admin") {
  server.use(meHandler(role), listNothing);
  renderApp("/settings?sub=knowledge");
  await screen.findByText(/Facts agents cannot observe/);
}

test("export downloads the YAML the server returns", async () => {
  server.use(http.get("/api/notes/export", () => new HttpResponse("version: 1\nsubjects: []\n", { headers: { "Content-Type": "application/yaml" } })));
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  await openPage();
  fireEvent.click(screen.getByRole("button", { name: "Export YAML" }));
  await waitFor(() => expect(click).toHaveBeenCalled());
  const blob = (URL.createObjectURL as ReturnType<typeof vi.fn>).mock.calls[0][0] as Blob;
  expect(await blob.text()).toBe("version: 1\nsubjects: []\n");
});

test("import sends the file as YAML and reports what was queued and what was left out", async () => {
  let sent: { type: string | null; body: string } | null = null;
  server.use(
    http.post("/api/notes/import", async ({ request }) => {
      sent = { type: request.headers.get("Content-Type"), body: await request.text() };
      return HttpResponse.json({
        created: 2,
        skipped: [{ subject_kind: "asset", subject_id: "a-1", relation: "runbook", reason: "already declared" }],
      });
    }),
  );
  await openPage();
  const file = new File(["version: 1\nsubjects: []\n"], "claims.yaml", { type: "application/yaml" });
  fireEvent.change(screen.getByLabelText("Claims YAML file"), { target: { files: [file] } });
  expect(await screen.findByText(/2 claims queued for review, 1 left out/)).toBeInTheDocument();
  expect(screen.getByText(/asset a-1 · runbook: already declared/)).toBeInTheDocument();
  expect(sent).toEqual({ type: "application/yaml", body: "version: 1\nsubjects: []\n" });
});

test("a refused import shows the server's reason", async () => {
  server.use(
    http.post("/api/notes/import", () =>
      HttpResponse.json({ title: "Bad Request", status: 400, detail: "the import is not a valid claims export: version must be 1" }, { status: 400 }),
    ),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("Claims YAML file"), { target: { files: [new File(["x"], "x.yaml")] } });
  expect(await screen.findByText(/version must be 1/)).toBeInTheDocument();
});

test("a viewer sees neither button", async () => {
  await openPage("viewer");
  expect(screen.queryByRole("button", { name: "Export YAML" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Import YAML" })).not.toBeInTheDocument();
});
