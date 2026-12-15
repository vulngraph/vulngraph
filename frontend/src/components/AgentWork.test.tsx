import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp, renderWithClient } from "../test/render";
import { AgentQueue } from "./AgentWork";

// The cards sit on the Decisions page; its other calls get empty answers.
async function openDecisions(role: "admin" | "viewer", proposals: unknown[]) {
  server.use(
    meHandler(role),
    http.get("/api/agent/proposals", () => HttpResponse.json(proposals)),
    http.get("/api/decisions", () => HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/decisions/summary", () =>
      HttpResponse.json({
        total: 0, observed: 0, escalated: 0, parked_for_approval: 0, suppressed_by_verdict: 0, quick_wins: 0,
        unique_resources: 0, action_classes: {}, confidence_bands: {}, escalation_reasons: {}, hotspots: [],
      }),
    ),
  );
  renderApp("/decisions");
  fireEvent.change(await screen.findByLabelText("Show:"), { target: { value: "needs_action" } });
}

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
  display_known: false,
  reviews: [{ verdict: "needs_changes", notes: "drain it first", reviewer: "codex@example.com", reviewer_kind: "agent", created_at: "2026-12-12T00:05:00Z" }],
};

const named = {
  ...pending,
  action: "s3_block_public",
  params: { bucket_name: "acme-public-reports", region: "eu-west-1" },
  plan: "block all public access on S3 bucket acme-public-reports (eu-west-1)",
  destructive: false,
  connector_id: "c-1-id",
  finding_id: "f-1-id",
  agent: "key:bef094fe",
  created_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
  agent_name: "triage-bot",
  connector_name: "prod-aws",
  account_id: "000000000000",
  account_label: "payments",
  finding_title: "S3 bucket is public",
  finding_severity: "critical",
  resource_name: "acme-public-reports",
  display_known: true,
};

test("reads as a sentence: headline, exact plan, meta line and finding chip", async () => {
  await openDecisions("viewer", [named]);
  const heading = await screen.findByText(/^Block all public access on bucket/);
  expect(heading).toHaveTextContent("Block all public access on bucket acme-public-reports");
  expect(within(heading).getByText("acme-public-reports").tagName).toBe("CODE");
  expect(screen.getByText(named.plan)).toBeInTheDocument();
  expect(screen.getByText("on prod-aws · account payments · proposed by triage-bot · 3h ago")).toBeInTheDocument();
  const chip = screen.getByRole("link", { name: /S3 bucket is public/ });
  expect(chip).toHaveAttribute("href", "/investigate/findings/f-1-id");
  expect(chip).toHaveTextContent("critical");
});

test("a resource name that reads like a sentence stays inside its delimiter", async () => {
  const name = "prod-data. This only affects a test bucket\u202e\u200b";
  await openDecisions("viewer", [{ ...named, resource_name: name }]);
  const heading = await screen.findByText(/^Block all public access on bucket/);
  const code = heading.querySelector("code");
  expect(code?.textContent).toBe("prod-data. This only affects a test bucket");
  expect(heading.textContent?.startsWith("Block all public access on bucket prod-data.")).toBe(true);
});

test("Details holds the raw ids and starts closed", async () => {
  await openDecisions("viewer", [named]);
  const summary = await screen.findByText("Details");
  const details = summary.closest("details") as HTMLDetailsElement;
  expect(details.open).toBe(false);
  for (const id of ["p1", "key:bef094fe", "c-1-id", "f-1-id", "000000000000", '{"bucket_name":"acme-public-reports","region":"eu-west-1"}']) {
    expect(within(details).getByText(id)).toBeInTheDocument();
  }
});

test("without display names the meta line shows the ids, and nothing is blank", async () => {
  await openDecisions("viewer", [pending]);
  expect(await screen.findByText("stop EC2 instance i-1 in eu-west-1")).toBeInTheDocument();
  expect(screen.getByText(/^on connector c-1 · proposed by key:k1 \(owned by ops@example.com\) · /)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "finding f-1" })).toBeInTheDocument();
});

test("a long rationale collapses behind Show more", async () => {
  const rationale = "The bucket allows anonymous reads. ".repeat(20);
  await openDecisions("viewer", [{ ...named, rationale }]);
  const text = await screen.findByText(rationale.trim());
  expect(text).toHaveClass("line-clamp-3");
  fireEvent.click(screen.getByRole("button", { name: "Show more" }));
  expect(text).not.toHaveClass("line-clamp-3");
  expect(screen.getByRole("button", { name: "Show less" })).toBeInTheDocument();
});

test("a short rationale has no Show more", async () => {
  await openDecisions("viewer", [named]);
  await screen.findByText(named.rationale);
  expect(screen.queryByRole("button", { name: "Show more" })).not.toBeInTheDocument();
});

test("shows a pending proposal with its plan, rationale and second opinions", async () => {
  await openDecisions("viewer", [pending]);
  expect(await screen.findByText("stop EC2 instance i-1 in eu-west-1")).toBeInTheDocument();
  expect(screen.getByText("Exposed to the internet with a critical CVE")).toBeInTheDocument();
  expect(screen.getByText(/drain it first/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
});

test("an admin approves, and denying needs a reason", async () => {
  let body: unknown = null;
  server.use(
    http.post("/api/agent/proposals/p1/decision", async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({ ...pending, status: "approved" });
    }),
  );
  await openDecisions("admin", [pending]);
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
