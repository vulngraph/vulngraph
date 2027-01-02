import { fireEvent, screen, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import type { FindingContext } from "../lib/api";
import { server } from "../test/setup";
import { renderWithClient, testClient } from "../test/render";
import { InlineTeachCard } from "./InlineTeachCard";

const finding = { id: "f-1", resource_id: "resource-1", provenance: { account_id: "account-1" }, environment: "unknown", code_links_known: true } as FindingContext;

test("is hidden for non-admins and when both contexts are known", () => {
  const view = renderWithClient(<InlineTeachCard finding={finding} isAdmin={false} />);
  expect(screen.queryByText("Teach Vulngraph")).not.toBeInTheDocument();
  view.unmount();
  renderWithClient(<InlineTeachCard finding={{ ...finding, environment: "prod", code_links: [{ repo: "example/repo" }] as FindingContext["code_links"] }} isAdmin />);
  expect(screen.queryByText("Teach Vulngraph")).not.toBeInTheDocument();
});

test("saves a scoped deploys_from claim and invalidates notes and findings", async () => {
  let body: Record<string, unknown> | undefined;
  server.use(http.post("/api/notes", async ({ request }) => { body = await request.json() as Record<string, unknown>; return HttpResponse.json({ id: "note-1" }); }));
  const client = testClient();
  const invalidated = vi.spyOn(client, "invalidateQueries");
  const before = Date.now();
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />, client);
  fireEvent.change(await screen.findByLabelText("Repository"), { target: { value: " example/repo " } });
  fireEvent.change(screen.getByLabelText("Repository path"), { target: { value: " infra/app " } });
  fireEvent.click(screen.getAllByLabelText("Apply to whole account")[1]);
  fireEvent.click(screen.getByRole("button", { name: "Save repo" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Saved — code-fix plans will use it after the next claim recheck (include a file path for file-level planning).");
  expect(body).toMatchObject({ subject_kind: "account", subject_id: "account-1", relation: "deploys_from", value: { repo: "example/repo", path: "infra/app" }, audience: [] });
  expect(new Date(body!.verify_by as string).getTime() - before).toBeGreaterThanOrEqual(90 * 86400000);
  expect(new Date(body!.expires_at as string).getTime() - before).toBeGreaterThanOrEqual(365 * 86400000);
  await waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: ["notes"] }));
  expect(invalidated).toHaveBeenCalledWith({ queryKey: ["finding"] });
});

test("saves a custom environment name and tier on the resource", async () => {
  let body: Record<string, unknown> | undefined;
  server.use(http.post("/api/notes", async ({ request }) => { body = await request.json() as Record<string, unknown>; return HttpResponse.json({ id: "note-2" }); }));
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />);
  fireEvent.change(await screen.findByLabelText("Custom environment name"), { target: { value: " sandbox " } });
  fireEvent.change(screen.getByLabelText("Environment risk tier"), { target: { value: "dev" } });
  fireEvent.click(screen.getByRole("button", { name: "Save environment" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Saved — agents will see this environment claim on future lookups.");
  expect(body).toMatchObject({ subject_kind: "asset", subject_id: "resource-1", relation: "environment", value: { label: "sandbox", tier: "dev" }, audience: [] });
});

test("quick environment choice applies to the account when selected", async () => {
  let body: Record<string, unknown> | undefined;
  server.use(http.post("/api/notes", async ({ request }) => { body = await request.json() as Record<string, unknown>; return HttpResponse.json({ id: "note-3" }); }));
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />);
  fireEvent.click((await screen.findAllByLabelText("Apply to whole account"))[0]);
  fireEvent.click(screen.getByRole("button", { name: "Staging" }));
  expect(await screen.findByRole("status")).toBeInTheDocument();
  expect(body).toMatchObject({ subject_kind: "account", subject_id: "account-1", relation: "environment", value: { label: "staging", tier: "staging" } });
});

test("rejects invalid repository paths and reports failed writes", async () => {
  server.use(http.post("/api/notes", () => HttpResponse.json({ detail: "write failed" }, { status: 500 })));
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />);
  fireEvent.change(await screen.findByLabelText("Repository"), { target: { value: "example/repo" } });
  fireEvent.change(screen.getByLabelText("Repository path"), { target: { value: "../other" } });
  expect(screen.getByRole("button", { name: "Save repo" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Repository path"), { target: { value: "infra" } });
  fireEvent.click(screen.getByRole("button", { name: "Save repo" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("write failed");
  expect(screen.queryByText(/Saved —/)).not.toBeInTheDocument();
});

test("existing asset and account claims are checked across pages after reload", async () => {
  let secondPageRead = false;
  let accountRead = false;
  server.use(http.get("/api/notes", ({ request }) => {
    const q = new URL(request.url).searchParams;
    if (q.get("subject_kind") === "asset" && !q.has("cursor")) return HttpResponse.json([], { headers: { "X-Next-Cursor": "next" } });
    if (q.get("subject_kind") === "asset") {
      secondPageRead = true;
      return HttpResponse.json([{ relation: "environment" }]);
    }
    accountRead = true;
    return HttpResponse.json([{ relation: "deploys_from" }]);
  }));
  const client = testClient();
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />, client);
  await waitFor(() => expect(secondPageRead && accountRead).toBe(true));
  await waitFor(() => expect(client.getQueryData(["notes", "subject-claims", "asset", "resource-1"])).toEqual([{ relation: "environment" }]));
  await waitFor(() => expect(client.getQueryData(["notes", "subject-claims", "account", "account-1"])).toEqual([{ relation: "deploys_from" }]));
  expect(screen.queryByText("Teach Vulngraph")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Repository")).not.toBeInTheDocument();
});

test("an account environment claim hides only its matching question", async () => {
  server.use(http.get("/api/notes", ({ request }) => HttpResponse.json(
    new URL(request.url).searchParams.get("subject_kind") === "account" ? [{ relation: "environment" }] : [],
  )));
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />);
  expect(await screen.findByLabelText("Repository")).toBeInTheDocument();
  expect(screen.queryByLabelText("Custom environment name")).not.toBeInTheDocument();
});

test("skips unknown code links and unsupported resource types", async () => {
  const view = renderWithClient(<InlineTeachCard finding={{ ...finding, code_links_known: false }} isAdmin />);
  expect(await screen.findByText("What environment is this resource/account?")).toBeInTheDocument();
  expect(screen.queryByLabelText("Repository")).not.toBeInTheDocument();
  view.unmount();
  for (const resource_type of ["package", "github_repo"]) {
    const component = renderWithClient(<InlineTeachCard finding={{ ...finding, resource_type }} isAdmin />);
    expect(screen.queryByText("Teach Vulngraph")).not.toBeInTheDocument();
    component.unmount();
  }
  const component = renderWithClient(<InlineTeachCard finding={{ ...finding, resource_type: "instance", provenance: { ...finding.provenance, resource_type: "github_repo" } } as FindingContext} isAdmin />);
  expect(screen.queryByText("Teach Vulngraph")).not.toBeInTheDocument();
  component.unmount();
});

test("does not ask when subject claims could not be read", async () => {
  server.use(http.get("/api/notes", () => HttpResponse.json({ detail: "unavailable" }, { status: 500 })));
  renderWithClient(<InlineTeachCard finding={finding} isAdmin />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load existing claims.");
  expect(screen.queryByLabelText("Repository")).not.toBeInTheDocument();
});
