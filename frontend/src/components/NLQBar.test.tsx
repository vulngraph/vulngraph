import { fireEvent, render, screen } from "@testing-library/react";
import { http, HttpResponse, delay } from "msw";
import { expect, test, vi } from "vitest";
import { NLQBar } from "./NLQBar";
import { server } from "../test/setup";

const QUESTION = "which IAM roles can escalate to admin";
const CYPHER = "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t ORDER BY t.score DESC LIMIT 50";

const answered = {
  nodes: [
    { id: "role-a", type: "iam_role", name: "deployer", provider: "aws", max_score: 82 },
    { id: "role-b", type: "iam_role", name: "break-glass", provider: "aws" },
  ],
  edges: [{ src_id: "role-a", dst_id: "role-b", edge_type: "CanEscalateTo" }],
  truncated: false,
  addresses_known: true,
  columns: [],
  rows: [],
  generated_cypher: CYPHER,
  interpretation: "IAM roles with a CanEscalateTo path to another IAM role",
  not_applied: [{ term: "admin", reason: "no IamRole property records administrator permissions" }],
  unapplied_filters: [{ name: "admin", hint: "admin is expressible only for permission sets" }],
  confirmed_only_exposure: false,
  warnings: [] as string[],
  result_rows: 1,
};

function problem(status: number, detail: string) {
  return HttpResponse.json({ type: "about:blank", title: "Error", status, detail }, { status });
}

function ask(onQuery = vi.fn()) {
  render(<NLQBar onQuery={onQuery} />);
  const input = screen.getByRole("textbox", { name: /Ask AI/ });
  fireEvent.change(input, { target: { value: QUESTION } });
  fireEvent.click(screen.getByRole("button", { name: /Ask AI/ }));
  return { onQuery, input };
}

test("the Ask AI button is disabled with a reason until there is a question", () => {
  render(<NLQBar onQuery={vi.fn()} />);
  const button = screen.getByRole("button", { name: /Ask AI/ });
  expect(button).toBeDisabled();
  expect(button).toHaveAttribute("title", "Type a question first");
  fireEvent.change(screen.getByRole("textbox", { name: /Ask AI/ }), { target: { value: "roles" } });
  expect(button).toBeEnabled();
  expect(button.className).toContain("bg-purple-500");
});

test("an answer is shown in words from the result, with the AI's reading and what it did not apply", async () => {
  server.use(http.post("/api/graph/nl", () => HttpResponse.json(answered)));
  const { onQuery, input } = ask();

  expect(await screen.findByText("Found 2 nodes (IAM role: 2) linked by 1 relationship.")).toBeInTheDocument();
  expect(screen.getByText(/Highest risk: deployer \(82\)/)).toBeInTheDocument();
  expect(screen.getByText(answered.interpretation)).toBeInTheDocument();
  expect(screen.getByText(/IamRole —CanEscalateTo→ IamRole · sorted by t.score DESC · at most 50/)).toBeInTheDocument();
  expect(screen.getByText(/Not applied/)).toBeInTheDocument();
  // The model and the server both name "admin": listed once, as the server's check.
  expect(screen.getAllByText(/^“admin”/)).toHaveLength(1);
  expect(screen.getByText(/“admin”: the question mentions it.*permission sets \(checked against the query\)/)).toBeInTheDocument();
  // The question stays, both in the box (editable) and beside the answer.
  expect(input).toHaveValue(QUESTION);
  expect(screen.getByText(`“${QUESTION}”`)).toBeInTheDocument();
  expect(onQuery).toHaveBeenCalledWith(CYPHER, QUESTION, expect.objectContaining({ generated_cypher: CYPHER }));
});

test("asking shows a loading state that can be stopped", async () => {
  server.use(http.post("/api/graph/nl", async () => { await delay("infinite"); return HttpResponse.json(answered); }));
  ask();
  expect(await screen.findByRole("status")).toHaveTextContent("Asking…");
  fireEvent.click(screen.getByRole("button", { name: "stop" }));
  expect(await screen.findByRole("button", { name: /Ask AI/ })).toBeEnabled();
});

test.each([
  [400, "NL query translation is not configured", /needs an LLM provider/],
  [400, "question is required", /refused as sent/],
  [422, "the AI generated a query that is not read-only, so it was not run", /the graph knows/],
  [429, "Rate limited", /wait a moment/],
  [503, "the monthly AI budget is spent", /not about your question/],
  [504, "the AI provider did not answer in time", /not about your question/],
])("a %i failure shows its reason and what to do", async (status, detail, hint) => {
  server.use(http.post("/api/graph/nl", () => problem(status, detail)));
  const { onQuery } = ask();
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("Ask AI failed:");
  expect(alert).toHaveTextContent(detail);
  expect(alert).toHaveTextContent(hint);
  expect(alert).toHaveTextContent(QUESTION);
  expect(onQuery).not.toHaveBeenCalled();
});

test("a reply with no query is an error, not a silent no-op", async () => {
  server.use(http.post("/api/graph/nl", () => HttpResponse.json({ ...answered, generated_cypher: "" })));
  ask();
  expect(await screen.findByRole("alert")).toHaveTextContent("The AI returned no query for this question.");
});

// An admin answer says how many principals the identity census counts as
// unconfirmed admins, and never counts them as admin.
test("an admin answer names the roles whose admin is unconfirmed", async () => {
  const note = "the identity census counts 3 AWS roles and users whose policies grant admin while their admin is unconfirmed (scps_unread 3), so they are not counted as admin";
  server.use(http.post("/api/graph/nl", () =>
    HttpResponse.json({
      ...answered, not_applied: [], unapplied_filters: [],
      admin_unconfirmed: { known: true, unconfirmed: 3, unconfirmed_by_reason: { scps_unread: 3 }, unknown: 0, unknown_by_reason: {}, note },
    })));
  ask();
  expect(await screen.findByText(`Admin unconfirmed: ${note}`)).toBeInTheDocument();
});

// Ask AI shows the coverage caveat MCP graph_query gives the same answer.
test("an answer carries its graph-coverage warnings", async () => {
  const w = "the question names rds_cluster, but the query filters on rds_instance instead: its answer is not a count or list of rds_cluster";
  server.use(http.post("/api/graph/nl", () => HttpResponse.json({ ...answered, not_applied: [], unapplied_filters: [], warnings: [w] })));
  ask();
  expect(await screen.findByText(w)).toBeInTheDocument();
});

test("an exposure answer kept to confirmed exposure says so", async () => {
  server.use(http.post("/api/graph/nl", () => HttpResponse.json({ ...answered, not_applied: [], unapplied_filters: [], confirmed_only_exposure: true })));
  ask();
  expect(await screen.findByText(/“every exposure tier”: the query filters on exposed/)).toBeInTheDocument();
});
