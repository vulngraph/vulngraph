import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { gapPrefill } from "../lib/claims";

const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

const proposal = {
  id: "p1",
  subject_kind: "asset",
  subject_id: "arn:aws:rds:db-1",
  body: "seen in the plan output",
  author: "mcp:alice@example.com",
  author_kind: "agent",
  status: "proposed",
  created_at: "2026-12-14T00:00:00Z",
  expires_at: inDays(20),
  confirmed_by: "",
  confirmed_at: null,
  relation: "deploys_from",
  value: { repo: "acme/infra", path: "stacks/db" },
  audience: [],
  verify_by: inDays(20),
  use: "lead",
  content_hash: "h".repeat(64),
  evidence: [
    { kind: "finding", id: "f-9" },
    { kind: "asset", id: "arn:aws:rds:db-1" },
    { kind: "run", id: "inv-7" },
  ],
  proposed_by: { credential_id: "k1", credential_name: "triage-bot", owner: "alice@example.com" },
  cited_by_count: 1,
  check: { state: "fresh", checked_at: inDays(0), changed_at: null },
  conflicts: [
    {
      id: "c1", subject_kind: "asset", subject_id: "arn:aws:rds:db-1", body: "", author: "bob@example.com", author_kind: "person",
      status: "confirmed", created_at: "2026-12-01T00:00:00Z", expires_at: inDays(90), confirmed_by: "", confirmed_at: null,
      relation: "deploys_from", value: { repo: "acme/legacy" }, audience: [], verify_by: inDays(30),
    },
  ],
};

function notesHandler(proposals: unknown[]) {
  return http.get("/api/notes", ({ request }) => {
    const claims = new URL(request.url).searchParams.get("claims");
    return HttpResponse.json(claims === "proposed" ? proposals : []);
  });
}

async function openPage(proposals: unknown[] = [proposal]) {
  server.use(meHandler("admin"), notesHandler(proposals));
  renderApp("/settings?sub=knowledge");
  await screen.findByText("Proposed by agents");
}

test("a proposal shows its value, evidence, credential, remark and the claim it contradicts", async () => {
  await openPage();
  expect(await screen.findByText("stacks/db")).toBeInTheDocument();
  expect(screen.getByText("triage-bot")).toBeInTheDocument();
  expect(screen.getByText(/owner alice@example.com/)).toBeInTheDocument();
  expect(screen.getByText(/proposed again by 1 other credential/)).toBeInTheDocument();
  expect(screen.getByText(/graph evidence: fresh/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "f-9" })).toHaveAttribute("href", "/investigate/findings/f-9");
  expect(screen.getAllByRole("link", { name: "arn:aws:rds:db-1" })[0]).toHaveAttribute("href", "/investigate/assets/arn%3Aaws%3Ards%3Adb-1");
  expect(screen.getByText("inv-7")).toBeInTheDocument();
  expect(screen.getByText(/seen in the plan output/)).toBeInTheDocument();
  expect(screen.getByText("Contradicts a declared claim")).toBeInTheDocument();
  expect(screen.getByText("acme/legacy")).toBeInTheDocument();
});

test("accepting sends the content hash on screen", async () => {
  let sent: { id: string; body: Record<string, unknown> } | null = null;
  server.use(
    http.post("/api/notes/:id/confirm", async ({ params, request }) => {
      sent = { id: params.id as string, body: (await request.json()) as Record<string, unknown> };
      return HttpResponse.json({ ...proposal, status: "confirmed" });
    }),
  );
  await openPage();
  await screen.findByText("stacks/db");
  fireEvent.click(screen.getByRole("button", { name: "Accept" }));
  await waitFor(() => expect(sent).not.toBeNull());
  expect(sent).toEqual({ id: "p1", body: { if_hash: "h".repeat(64) } });
});

test("accepting your own credential's proposal shows the server's reason inline", async () => {
  server.use(
    http.post("/api/notes/:id/confirm", () =>
      HttpResponse.json(
        { title: "Forbidden", status: 403, detail: "you own the credential that proposed this claim, so you cannot accept it" },
        { status: 403 },
      ),
    ),
  );
  await openPage();
  await screen.findByText("stacks/db");
  fireEvent.click(screen.getByRole("button", { name: "Accept" }));
  expect(await screen.findByText(/you own the credential that proposed this claim/)).toBeInTheDocument();
  expect(screen.getByText("stacks/db")).toBeInTheDocument();
});

test("a claim that changed since it was reviewed is refused with the server's message", async () => {
  server.use(
    http.post("/api/notes/:id/confirm", () =>
      HttpResponse.json({ title: "Conflict", status: 409, detail: "the claim is not the one you reviewed; reload it" }, { status: 409 }),
    ),
  );
  await openPage();
  await screen.findByText("stacks/db");
  fireEvent.click(screen.getByRole("button", { name: "Accept" }));
  expect(await screen.findByText(/not the one you reviewed/)).toBeInTheDocument();
});

test("reject needs a second click, then deletes the proposal", async () => {
  let deleted = "";
  server.use(
    http.delete("/api/notes/:id", ({ params }) => {
      deleted = params.id as string;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  await openPage();
  await screen.findByText("stacks/db");
  fireEvent.click(screen.getByRole("button", { name: "Reject" }));
  expect(deleted).toBe("");
  fireEvent.click(await screen.findByRole("button", { name: "Confirm reject?" }));
  await waitFor(() => expect(deleted).toBe("p1"));
});

test("an empty queue and a failed load are told apart", async () => {
  await openPage([]);
  expect(await screen.findByText("No proposals are waiting.")).toBeInTheDocument();
});

test("a failed load of proposals is an error, not an empty queue", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/notes", ({ request }) =>
      new URL(request.url).searchParams.get("claims") === "proposed" ? HttpResponse.json({ detail: "boom" }, { status: 500 }) : HttpResponse.json([]),
    ),
  );
  renderApp("/settings?sub=knowledge");
  expect(await screen.findByText(/Could not load proposals: boom/)).toBeInTheDocument();
  expect(screen.queryByText("No proposals are waiting.")).not.toBeInTheDocument();
});

test("a viewer sees neither proposals nor gaps, and the page asks for neither", async () => {
  const asked: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/notes", ({ request }) => {
      asked.push(new URL(request.url).searchParams.get("claims") ?? "");
      return HttpResponse.json([]);
    }),
    http.get("/api/notes/gaps", () => {
      asked.push("gaps");
      return HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [], suggestions_known: true });
    }),
  );
  renderApp("/settings?sub=knowledge");
  await screen.findByText("No claims declared yet.");
  expect(screen.queryByText("Proposed by agents")).not.toBeInTheDocument();
  expect(screen.queryByText("Knowledge gaps")).not.toBeInTheDocument();
  expect(asked).toEqual(["all"]);
});

const gap = {
  subject_kind: "asset",
  subject_id: "arn:aws:s3:::stray",
  account: "111122223333",
  lookups: 12,
  credentials: 3,
  suggestion: {
    account: "111122223333", relation: "deploys_from" as const, value: { repo: "acme/infra" }, coverage: "412 of 470 resources",
    matching: 412, total: 470, exceptions: [],
  },
};

test("gaps list lookups and credentials, and Declare opens the form with the suggested claim", async () => {
  server.use(
    http.get("/api/notes/gaps", () =>
      HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [gap], suggestions_known: true }),
    ),
  );
  await openPage([]);
  expect(await screen.findByText(/12 lookups by 3 credentials/)).toBeInTheDocument();
  expect(screen.getByText(/412 of 470 resources/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Declare" }));
  await waitFor(() => expect(screen.getByLabelText("Repo")).toHaveValue("acme/infra"));
  expect(screen.getByLabelText("Subject")).toHaveValue("account");
  expect(screen.getByLabelText("Account id")).toHaveValue("111122223333");
});

test("a gap with no suggestion opens the form on the asset", async () => {
  server.use(
    http.get("/api/notes/gaps", () =>
      HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [{ ...gap, suggestion: null }], suggestions_known: true }),
    ),
  );
  await openPage([]);
  await screen.findByText(/12 lookups by 3 credentials/);
  fireEvent.click(screen.getByRole("button", { name: "Declare" }));
  await waitFor(() => expect(screen.getByLabelText("Asset id")).toHaveValue("arn:aws:s3:::stray"));
  expect(within(screen.getByLabelText("Relation")).getByRole("option", { name: "Deploys from" })).toBeInTheDocument();
});

test("unreadable suggestions and a failed gaps load are said", async () => {
  server.use(
    http.get("/api/notes/gaps", () =>
      HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [{ ...gap, suggestion: null }], suggestions_known: false }),
    ),
  );
  await openPage([]);
  expect(await screen.findByText(/suggested declarations could not be read/)).toBeInTheDocument();

  server.use(http.get("/api/notes/gaps", () => HttpResponse.json({ detail: "pg down" }, { status: 500 })));
  renderApp("/settings?sub=knowledge");
  expect(await screen.findByText(/Could not load gaps: pg down/)).toBeInTheDocument();
});

test("gapPrefill", () => {
  expect(gapPrefill({ subject_id: "a-1", suggestion: null })).toEqual({ relation: "deploys_from", subjectKind: "asset", subjectId: "a-1" });
  expect(gapPrefill(gap)).toEqual({ relation: "deploys_from", subjectKind: "account", subjectId: "111122223333", repo: "acme/infra", path: "" });
  expect(
    gapPrefill({ subject_id: "a-1", suggestion: { ...gap.suggestion, relation: "accountable_team" as const, value: { team: "x" } } }),
  ).toEqual({ relation: "deploys_from", subjectKind: "asset", subjectId: "a-1" });
});
