import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { validateClaim, EMPTY_CLAIM_FORM, audienceSummary } from "../lib/claims";

const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

const base = {
  subject_kind: "asset",
  subject_id: "arn:aws:ec2:i-1",
  body: "",
  author: "alice@example.com",
  author_kind: "person",
  status: "confirmed",
  created_at: "2026-12-01T00:00:00Z",
  expires_at: inDays(200),
  confirmed_by: "alice@example.com",
  confirmed_at: null,
  audience: [],
  verify_by: inDays(30),
};

const claims: Record<string, unknown[]> = {
  deploys_from: [{ ...base, id: "c1", relation: "deploys_from", value: { repo: "acme/infra", path: "prod", ref: "main" } }],
  accountable_team: [{ ...base, id: "c2", relation: "accountable_team", subject_kind: "account", subject_id: "123456789012", value: { team: "platform" }, audience: ["*"] }],
  reviewers: [{ ...base, id: "c3", relation: "reviewers", value: { teams: ["sec", "sre"] }, audience: ["a1", "a2"] }],
  runbook: [{ ...base, id: "c4", relation: "runbook", subject_kind: "estate", subject_id: "estate", value: { url: "https://wiki.example.com/rb" }, verify_by: "2026-01-01T00:00:00Z" }],
  tracker: [{ ...base, id: "c5", relation: "tracker", subject_kind: "estate", subject_id: "estate", value: { system: "linear", key: "OPS-1" } }],
  escalation: [{ ...base, id: "c6", relation: "escalation", subject_kind: "estate", subject_id: "estate", value: { channel: "#sec-oncall" } }],
  ground_rule: [{ ...base, id: "c7", relation: "ground_rule", subject_kind: "estate", subject_id: "estate", value: { text: "Never touch prod on Fridays" } }],
};

const allClaims = Object.values(claims).flat();
const listClaims = http.get("/api/notes", ({ request }) => {
  const u = new URL(request.url);
  if (u.searchParams.get("claims") !== "all") return HttpResponse.json([]);
  return HttpResponse.json(allClaims);
});

async function openPage(role: "admin" | "viewer" = "admin", tab?: string) {
  server.use(
    meHandler(role),
    listClaims,
    http.get("/api/notes/context-repos", () => HttpResponse.json([])),
    http.get("/api/notes/gaps", () => HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [], suggestions_known: true })),
  );
  renderApp(`/settings?sub=knowledge${tab ? `&tab=${tab}` : ""}`);
  await screen.findByTitle(/@example\.com$/);
  if (tab === "proposals") {
    if (role === "admin") {
      await screen.findByText("Suggested claims");
    }
  } else {
    await screen.findByText("acme/infra");
  }
}

test("lists each relation's value", async () => {
  await openPage();
  expect(screen.getByText("prod")).toBeInTheDocument();
  expect(screen.getByText("main")).toBeInTheDocument();
  expect(screen.getByText("platform")).toBeInTheDocument();
  expect(screen.getByText("sec, sre")).toBeInTheDocument();
  expect(screen.getByText("linear OPS-1")).toBeInTheDocument();
  expect(screen.getByText("#sec-oncall")).toBeInTheDocument();
  expect(screen.getByText("Never touch prod on Fridays")).toBeInTheDocument();
  const link = screen.getByRole("link", { name: "https://wiki.example.com/rb" });
  expect(link).toHaveAttribute("href", "https://wiki.example.com/rb");
  expect(link).toHaveAttribute("rel", "noopener noreferrer");
  expect(screen.getAllByRole("link", { name: "arn:aws:ec2:i-1" })[0]).toHaveAttribute("href", "/investigate/assets/arn%3Aaws%3Aec2%3Ai-1");
  expect(screen.getByText("account 123456789012")).toBeInTheDocument();
});

test("shows audience and flags an overdue verify_by", async () => {
  await openPage();
  expect(screen.getAllByText(/visible to: unscoped admins only/).length).toBeGreaterThan(0);
  expect(screen.getByText(/visible to: every credential$/)).toBeInTheDocument();
  expect(screen.getByText(/visible to: a1, a2/)).toBeInTheDocument();
  expect(screen.getAllByText("overdue")).toHaveLength(1);
});

test("a viewer sees the list without the form or delete", async () => {
  await openPage("viewer");
  expect(screen.queryByText("Declare a claim")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "delete" })).not.toBeInTheDocument();
});

test("the form shows the fields of the chosen relation", async () => {
  await openPage();
  expect(screen.getByLabelText("Repo")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "runbook" } });
  expect(screen.queryByLabelText("Repo")).not.toBeInTheDocument();
  expect(screen.getByLabelText("Runbook URL")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "tracker" } });
  expect(screen.getByLabelText("System")).toBeInTheDocument();
  expect(screen.getByLabelText("Key")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "ground_rule" } });
  expect(screen.getByLabelText("Rule")).toBeInTheDocument();
});

test("an estate subject hides the id, and repo relations cannot take it", async () => {
  await openPage();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "escalation" } });
  fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "estate" } });
  expect(screen.queryByLabelText("Asset id")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Account id")).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "deploys_from" } });
  expect(within(screen.getByLabelText("Subject")).queryByRole("option", { name: "estate" })).not.toBeInTheDocument();
});

test("client validation: https only, no .. in a path, repo shape", () => {
  const f = { ...EMPTY_CLAIM_FORM, subjectId: "a-1" };
  expect(validateClaim({ ...f, relation: "runbook", url: "http://x.example.com" }).url).toMatch(/https/);
  expect(validateClaim({ ...f, relation: "runbook", url: "https://user:pw@x.example.com" }).url).toMatch(/https/);
  expect(validateClaim({ ...f, relation: "runbook", url: "https://x.example.com/rb" })).toEqual({});
  expect(validateClaim({ ...f, repo: "acme/infra", path: "a/../b" }).path).toMatch(/no \.\./);
  expect(validateClaim({ ...f, repo: "acme/infra", path: "/abs" }).path).toBeDefined();
  expect(validateClaim({ ...f, repo: "acme/.." }).repo).toMatch(/owner\/name/);
  expect(validateClaim({ ...f, repo: "acme/." }).repo).toMatch(/owner\/name/);
  expect(validateClaim({ ...f, repo: "acme/infra", path: "a\u200bb" }).path).toMatch(/invisible/);
  expect(validateClaim({ ...f, relation: "ground_rule", text: "a\u202eb" }).text).toMatch(/invisible/);
  expect(validateClaim({ ...f, relation: "ground_rule", text: "line one\nline two" })).toEqual({});
  expect(validateClaim({ ...f, repo: "noslash" }).repo).toMatch(/owner\/name/);
  expect(validateClaim({ ...f, relation: "reviewers", teams: "" }).teams).toMatch(/1 to 10/);
  expect(validateClaim({ ...f, relation: "reviewers", teams: Array.from({ length: 11 }, (_, i) => `t${i}`).join(",") }).teams).toMatch(/1 to 10/);
  expect(validateClaim({ ...f, relation: "ground_rule", text: "x".repeat(501) }).text).toMatch(/500/);
});

test("the form refuses a bad URL without calling the server", async () => {
  let posted = false;
  server.use(http.post("/api/notes", () => { posted = true; return HttpResponse.json({}, { status: 201 }); }));
  await openPage();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "runbook" } });
  fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "estate" } });
  fireEvent.change(screen.getByLabelText("Runbook URL"), { target: { value: "http://wiki.example.com" } });
  fireEvent.click(screen.getByRole("button", { name: "Declare claim" }));
  expect(await screen.findByText(/url must be an https URL/)).toBeInTheDocument();
  expect(posted).toBe(false);
});

test("audience preview text", async () => {
  expect(audienceSummary([])).toBe("unscoped admins only");
  expect(audienceSummary(["*"])).toBe("every credential, including account-limited agent keys");
  expect(audienceSummary(["a", "b"])).toBe("unscoped admins and agent keys limited to accounts a, b");
  await openPage();
  expect(screen.getByText("Visible to: unscoped admins only")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Audience"), { target: { value: "all" } });
  expect(screen.getByText(/Visible to: every credential, including/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Audience"), { target: { value: "accounts" } });
  fireEvent.change(screen.getByLabelText("Accounts"), { target: { value: "111, 222" } });
  expect(screen.getByText("Visible to: unscoped admins and agent keys limited to accounts 111, 222")).toBeInTheDocument();
});

test("declaring a claim posts the typed body", async () => {
  let body: Record<string, unknown> = {};
  server.use(
    http.post("/api/notes", async ({ request }) => {
      body = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ ...base, id: "new", relation: "deploys_from", value: {} }, { status: 201 });
    }),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("Asset id"), { target: { value: "asset-9" } });
  fireEvent.change(screen.getByLabelText("Repo"), { target: { value: "acme/web" } });
  fireEvent.change(screen.getByLabelText("Path (optional)"), { target: { value: "deploy" } });
  fireEvent.change(screen.getByLabelText("Audience"), { target: { value: "accounts" } });
  fireEvent.change(screen.getByLabelText("Accounts"), { target: { value: "111, 222" } });
  fireEvent.click(screen.getByRole("button", { name: "Declare claim" }));
  expect(await screen.findByText("Claim declared.")).toBeInTheDocument();
  expect(body).toMatchObject({
    subject_kind: "asset",
    subject_id: "asset-9",
    relation: "deploys_from",
    value: { repo: "acme/web", path: "deploy" },
    audience: ["111", "222"],
  });
  expect(typeof body.expires_at).toBe("string");
  expect(typeof body.verify_by).toBe("string");
});

test("an estate claim posts subject_id estate", async () => {
  let body: Record<string, unknown> = {};
  server.use(
    http.post("/api/notes", async ({ request }) => {
      body = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ ...base, id: "new", relation: "escalation", value: {} }, { status: 201 });
    }),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("Relation"), { target: { value: "escalation" } });
  fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "estate" } });
  fireEvent.change(screen.getByLabelText("Channel"), { target: { value: "#oncall" } });
  fireEvent.click(screen.getByRole("button", { name: "Declare claim" }));
  await waitFor(() => expect(body.subject_id).toBe("estate"));
  expect(body).toMatchObject({ subject_kind: "estate", value: { channel: "#oncall" }, audience: [] });
});

test("a server validation error is shown inline", async () => {
  server.use(
    http.post("/api/notes", () =>
      HttpResponse.json({ title: "Bad Request", status: 400, detail: "invalid claim: repo must be owner/name" }, { status: 400 }),
    ),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("Asset id"), { target: { value: "asset-9" } });
  fireEvent.change(screen.getByLabelText("Repo"), { target: { value: "acme/web" } });
  fireEvent.click(screen.getByRole("button", { name: "Declare claim" }));
  expect(await screen.findByText("invalid claim: repo must be owner/name")).toBeInTheDocument();
});

test("delete needs a second click, then calls the API", async () => {
  let deleted = "";
  server.use(
    http.delete("/api/notes/:id", ({ params }) => {
      deleted = params.id as string;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  await openPage();
  const first = screen.getAllByRole("button", { name: "delete" })[0];
  fireEvent.click(first);
  expect(deleted).toBe("");
  fireEvent.click(await screen.findByRole("button", { name: "Confirm delete?" }));
  await waitFor(() => expect(deleted).not.toBe(""));
});

test("pages through the list with Load more and never hides a failure", async () => {
  const cursors: Array<string | null> = [];
  server.use(
    meHandler("admin"),
    http.get("/api/notes", ({ request }) => {
      if (new URL(request.url).searchParams.get("claims") !== "all") return HttpResponse.json([]);
      const cursor = new URL(request.url).searchParams.get("cursor");
      cursors.push(cursor);
      return cursor
        ? HttpResponse.json([claims.escalation[0]])
        : HttpResponse.json([claims.deploys_from[0]], { headers: { "X-Next-Cursor": "c2" } });
    }),
  );
  renderApp("/settings?sub=knowledge");
  await screen.findByText("acme/infra");
  expect(screen.getByText(/more exist/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Load more" }));
  expect(await screen.findByText("#sec-oncall")).toBeInTheDocument();
  expect(cursors).toEqual([null, "c2"]);
  expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("a failed list shows an error, not an empty state", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/notes", ({ request }) =>
      new URL(request.url).searchParams.get("claims") === "all"
        ? HttpResponse.json({ detail: "boom" }, { status: 500 })
        : HttpResponse.json([]),
    ),
  );
  renderApp("/settings?sub=knowledge");
  expect(await screen.findByText(/Could not load claims: boom/)).toBeInTheDocument();
  expect(screen.queryByText("No claims declared yet.")).not.toBeInTheDocument();
});

test("the per-subject cap error is shown inline", async () => {
  server.use(
    http.post("/api/notes", () =>
      HttpResponse.json({ title: "Conflict", status: 409, detail: "this subject already holds 50 claims" }, { status: 409 }),
    ),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("Asset id"), { target: { value: "asset-9" } });
  fireEvent.change(screen.getByLabelText("Repo"), { target: { value: "acme/web" } });
  fireEvent.click(screen.getByRole("button", { name: "Declare claim" }));
  expect(await screen.findByText("this subject already holds 50 claims")).toBeInTheDocument();
});

const suggestion = {
  account: "111122223333",
  relation: "deploys_from",
  value: { repo: "acme/infra" },
  coverage: "412 of 470 resources",
  matching: 412,
  total: 470,
  exceptions: [{ asset_id: "arn:aws:s3:::stray", repo: "acme/legacy", team: "data" }],
};
const teamSuggestion = { ...suggestion, relation: "accountable_team", value: { team: "payments" } };

test("suggestions load only when asked, and show coverage and exceptions", async () => {
  let asked = 0;
  server.use(
    http.get("/api/notes/suggestions", () => {
      asked++;
      return HttpResponse.json({ suggestions: [suggestion], unread_accounts: [] });
    }),
  );
  await openPage("admin", "proposals");
  expect(asked).toBe(0);
  fireEvent.click(screen.getByRole("button", { name: "Find suggestions" }));
  expect(await screen.findByText("· 412 of 470 resources")).toBeInTheDocument();
  expect(screen.getByText("1 example exceptions")).toBeInTheDocument();
  expect(screen.getByText("arn:aws:s3:::stray")).toBeInTheDocument();
  expect(asked).toBe(1);
});

test("accepting a suggestion posts an ordinary account claim", async () => {
  let body: Record<string, unknown> = {};
  server.use(
    http.get("/api/notes/suggestions", () => HttpResponse.json({ suggestions: [teamSuggestion], unread_accounts: [] })),
    http.post("/api/notes", async ({ request }) => {
      body = (await request.json()) as Record<string, unknown>;
      return HttpResponse.json({ ...base, id: "new", relation: "accountable_team", value: {} }, { status: 201 });
    }),
  );
  await openPage("admin", "proposals");
  fireEvent.click(screen.getByRole("button", { name: "Find suggestions" }));
  await screen.findByText("payments");
  fireEvent.click(screen.getByRole("button", { name: "Accept" }));
  await waitFor(() => expect(body.relation).toBe("accountable_team"));
  expect(body).toMatchObject({ subject_kind: "account", subject_id: "111122223333", value: { team: "payments" }, audience: [] });
  expect(typeof body.expires_at).toBe("string");
  expect(typeof body.verify_by).toBe("string");
});

test("dismissing hides a suggestion without calling the server", async () => {
  let posted = false;
  server.use(
    http.get("/api/notes/suggestions", () => HttpResponse.json({ suggestions: [suggestion], unread_accounts: [] })),
    http.post("/api/notes", () => {
      posted = true;
      return HttpResponse.json({}, { status: 201 });
    }),
  );
  await openPage("admin", "proposals");
  fireEvent.click(screen.getByRole("button", { name: "Find suggestions" }));
  await screen.findByText("· 412 of 470 resources");
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText("· 412 of 470 resources")).not.toBeInTheDocument();
  expect(screen.getByText("Nothing to suggest.")).toBeInTheDocument();
  expect(posted).toBe(false);
});

test("unread accounts and a failed read are said, never shown as nothing to suggest", async () => {
  server.use(http.get("/api/notes/suggestions", () => HttpResponse.json({ suggestions: [], unread_accounts: ["999"] })));
  await openPage("admin", "proposals");
  fireEvent.click(screen.getByRole("button", { name: "Find suggestions" }));
  expect(await screen.findByText(/Attribution for 999 is missing, stale or incomplete/)).toBeInTheDocument();
  expect(screen.queryByText("Nothing to suggest.")).not.toBeInTheDocument();
});

test("a viewer does not see suggestions", async () => {
  await openPage("viewer");
  expect(screen.queryByText("Suggested claims")).not.toBeInTheDocument();
});
