import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { AgentProposals, AgentQueue } from "./AgentWork";

const pending = {
  id: "p1",
  root_id: "p1",
  revision: 1,
  supersedes_id: "",
  status: "pending",
  finding_id: "f-1",
  work_item_id: "",
  connector_id: "c-1",
  action: "ec2_stop",
  params: { instance_id: "i-1" },
  plan: "stop EC2 instance i-1 in eu-west-1",
  destructive: true,
  rationale: "Exposed to the internet with a critical CVE",
  agent: "key:k1",
  proposed_by: "ops@example.com",
  created_at: "2026-12-12T00:00:00Z",
  decided_by: "",
  decided_at: null,
  decision_reason: "",
  approval_expires_at: null,
  executed_at: null,
  execution_detail: "",
  execution_error: "",
  reviews: [{ verdict: "needs_changes", notes: "drain it first", reviewer: "codex@example.com", reviewer_kind: "agent", created_at: "2026-12-12T00:05:00Z" }],
};

test("shows a pending proposal with its plan, rationale and second opinions", async () => {
  server.use(meHandler("viewer"), http.get("/api/agent/proposals", () => HttpResponse.json([pending])));
  renderWithClient(<AgentProposals />);
  expect(await screen.findByText("stop EC2 instance i-1 in eu-west-1")).toBeInTheDocument();
  expect(screen.getByText("Exposed to the internet with a critical CVE")).toBeInTheDocument();
  expect(screen.getByText(/drain it first/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
});

test("an admin approves, and denying needs a reason", async () => {
  let body: unknown = null;
  server.use(
    meHandler("admin"),
    http.get("/api/agent/proposals", () => HttpResponse.json([pending])),
    http.post("/api/agent/proposals/p1/decision", async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({ ...pending, status: "approved" });
    }),
  );
  renderWithClient(<AgentProposals />);
  const deny = await screen.findByRole("button", { name: "Deny" });
  expect(deny).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(body).toEqual({ decision: "approved", reason: "" }));
  fireEvent.change(screen.getByLabelText("decision reason"), { target: { value: "too disruptive" } });
  expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();
});

test("a person hands an investigation to agents", async () => {
  let body: unknown = null;
  server.use(
    meHandler("analyst"),
    http.post("/api/agent/work-items", async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({}, { status: 201 });
    }),
  );
  renderWithClient(<AgentQueue />);
  fireEvent.change(await screen.findByLabelText("subject id"), { target: { value: "f-9" } });
  fireEvent.change(screen.getByLabelText("title"), { target: { value: "Is this bucket really public?" } });
  fireEvent.click(screen.getByRole("button", { name: "Hand to agents" }));
  await waitFor(() =>
    expect(body).toEqual({ subject_kind: "finding", subject_id: "f-9", title: "Is this bucket really public?", instructions: "", assignee: "" }),
  );
});
