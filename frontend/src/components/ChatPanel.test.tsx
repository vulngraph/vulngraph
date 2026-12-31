import { http, HttpResponse } from "msw";
import { render, waitFor, act, screen, fireEvent } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { ChatPanel } from "./ChatPanel";
import { Explore } from "../routes/Explore";
import { QueryClientProvider } from "@tanstack/react-query";
import { createQueryClient } from "../lib/queryClient";

const router = vi.hoisted(() => ({ navigate: vi.fn(), pathname: "/home", search: {} as Record<string, unknown> }));
vi.mock("@tanstack/react-router", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tanstack/react-router")>()),
  useNavigate: () => router.navigate,
  useRouterState: ({ select }: { select: (s: { location: { pathname: string; search: Record<string, unknown> } }) => unknown }) => select({ location: { pathname: router.pathname, search: router.search } }),
}));

// Minimal SSE body: one text delta, then done. The panel reads a fetch stream.
function chatHandler() {
  return http.post("/api/chat", () =>
    HttpResponse.text('data: {"type":"text","text":"ok"}\n\ndata: {"type":"done"}\n\n', {
      headers: { "Content-Type": "text/event-stream" },
    }),
  );
}

type StoredSession = { context?: string; messages: Array<{ role: string; content: string; error?: string }> };

function storedSessions(userId = "u1"): StoredSession[] {
  return JSON.parse(localStorage.getItem(`graph.chat.${userId}.sessions`) ?? "[]");
}

function openChat(message: string, context: string) {
  act(() => {
    window.dispatchEvent(new CustomEvent("graph:chat-open", { detail: { message, context } }));
  });
}

beforeEach(() => {
  localStorage.clear();
  router.navigate.mockClear();
  router.pathname = "/home";
  router.search = {};
});

test("graph links populate and autorun once, including navigation while mounted", async () => {
  const first = "MATCH (n) RETURN n LIMIT 1";
  const second = "MATCH (m) RETURN m LIMIT 2";
  const calls: string[] = [];
  router.pathname = "/investigate/graph";
  router.search = { q: first, autorun: 1 };
  server.use(http.post("/api/graph/cypher", async ({ request }) => {
    calls.push(((await request.json()) as { query: string }).query);
    return HttpResponse.json({ nodes: [], edges: [], rows: [], columns: [], truncated: false });
  }));
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><Explore /></QueryClientProvider>);
  expect(await screen.findByDisplayValue(first)).toBeInTheDocument();
  await waitFor(() => expect(calls).toEqual([first]));
  router.search = { q: second, autorun: "1" };
  view.rerender(<QueryClientProvider client={client}><Explore /></QueryClientProvider>);
  expect(await screen.findByDisplayValue(second)).toBeInTheDocument();
  await waitFor(() => expect(calls).toEqual([first, second]));
  const manual = "MATCH (x) RETURN x LIMIT 3";
  router.search = { q: manual };
  view.rerender(<QueryClientProvider client={client}><Explore /></QueryClientProvider>);
  expect(await screen.findByDisplayValue(manual)).toBeInTheDocument();
  expect(calls).toEqual([first, second]);
  router.search = { q: { malformed: true }, autorun: 1 };
  view.rerender(<QueryClientProvider client={client}><Explore /></QueryClientProvider>);
  expect(calls).toEqual([first, second]);
});

test("verified actions render and navigate without leaving the chat", async () => {
  const query = "MATCH (n) RETURN n LIMIT 1";
  const actions = [
    { kind: "graph_query", label: "Open in Graph (1 nodes · 0 edges)", path: "/investigate/graph", query },
    { kind: "finding", label: "A finding", path: "/investigate/findings/finding-1" },
    { kind: "asset", label: "An asset", path: "/investigate/assets/asset-1" },
  ];
  scriptedChat([sse(actions.map((a) => `event: action\ndata: ${JSON.stringify(a)}\n\n`).join("") + 'data: {"type":"text","text":"ok"}\n\ndata: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("investigate", "asset:a");
  const graph = await screen.findByRole("button", { name: /open in graph/i });
  expect(screen.getByRole("button", { name: /a finding/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /an asset/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Copy Cypher" })).toBeInTheDocument();
  fireEvent.click(graph);
  expect(router.navigate).toHaveBeenCalledWith({ to: "/investigate/graph", search: { q: query, autorun: "1" } });
  expect(screen.getByRole("dialog")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /a finding/i }));
  expect(router.navigate).toHaveBeenCalledWith({ to: "/investigate/findings/$id", params: { id: "finding-1" } });
  fireEvent.click(screen.getByRole("button", { name: /an asset/i }));
  expect(router.navigate).toHaveBeenCalledWith({ to: "/investigate/assets/$id", params: { id: "asset-1" }, hash: undefined });
});

test("model-written Cypher does not create an unverified graph action", async () => {
  scriptedChat([sse(`data: ${JSON.stringify({ type: "text", text: "```cypher\nMATCH (n) RETURN n\n```" })}\n\ndata: {"type":"done"}\n\n`)]);
  render(<ChatPanel userId="u1" />);
  openChat("investigate", "asset:a");
  expect(await screen.findByText("MATCH (n) RETURN n")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /run in graph/i })).not.toBeInTheDocument();
});

test("a different subject opens a fresh session; the same subject continues it", async () => {
  server.use(chatHandler());
  render(<ChatPanel userId="u1" />);

  // Ask about asset A — first session, bound to A's context.
  openChat("Investigate asset: web-lb. What is the risk?", "asset:web-lb");
  await waitFor(() => {
    const s = storedSessions();
    expect(s).toHaveLength(1);
    expect(s[0].context).toBe("asset:web-lb");
    expect(s[0].messages.filter((m) => m.role === "user")).toHaveLength(1);
  });

  // Verify finding B while A's chat is open — must NOT append to A's thread.
  openChat("Verify this finding against live state.", "finding:sg-open-to-world");
  await waitFor(() => {
    const s = storedSessions();
    expect(s).toHaveLength(2);
    expect(s[1].context).toBe("finding:sg-open-to-world");
    // A's thread untouched.
    expect(s[0].messages.filter((m) => m.role === "user")).toHaveLength(1);
  });

  // Same subject again — continues the existing thread, no third session.
  openChat("Anything else suspicious?", "finding:sg-open-to-world");
  await waitFor(() => {
    const s = storedSessions();
    expect(s).toHaveLength(2);
    expect(s[1].messages.filter((m) => m.role === "user")).toHaveLength(2);
  });
});

type ChatBody = { messages: Array<{ role: string; content: string }> };

// Each request gets the next scripted response; request bodies are recorded.
function scriptedChat(responses: Array<() => Response>) {
  const bodies: ChatBody[] = [];
  server.use(
    http.post("/api/chat", async ({ request }) => {
      bodies.push((await request.json()) as ChatBody);
      return responses[bodies.length - 1]();
    }),
  );
  return bodies;
}

const sse = (body: string) => () =>
  HttpResponse.text(body, { headers: { "Content-Type": "text/event-stream" } });

async function failedTurnIsShownButNotResent(failure: () => Response, shown: string) {
  const bodies = scriptedChat([failure, sse('data: {"type":"text","text":"fine"}\n\ndata: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);

  openChat("first question", "asset:a");
  await waitFor(() => {
    const msgs = storedSessions()[0]?.messages ?? [];
    expect(msgs).toHaveLength(2);
    expect(msgs[1].error).toContain(shown);
  });

  openChat("second question", "asset:a");
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[1].messages).toEqual([
    { role: "user", content: "first question" },
    { role: "user", content: "second question" },
  ]);
}

test("an error event marks the turn failed and keeps it out of history", async () => {
  await failedTurnIsShownButNotResent(
    sse('data: {"type":"text","text":"partial"}\n\ndata: {"type":"error","message":"the AI provider request failed"}\n\n'),
    "the AI provider request failed",
  );
});

test("a stream that ends without done is a failure, not an empty reply", async () => {
  await failedTurnIsShownButNotResent(sse(""), "cut off");
});

test("an error status before streaming shows the problem detail", async () => {
  await failedTurnIsShownButNotResent(
    () => HttpResponse.json({ status: 503, detail: "the AI provider request failed — try again" }, { status: 503 }),
    "try again",
  );
});

test("transcripts are stored per user, and another user's panel starts empty", async () => {
  server.use(chatHandler());
  const first = render(<ChatPanel userId="u1" />);
  openChat("what does u1 own?", "asset:a");
  await waitFor(() => expect(storedSessions("u1")[0]?.messages).toHaveLength(2));
  first.unmount();

  render(<ChatPanel userId="u2" />);
  act(() => {
    window.dispatchEvent(new CustomEvent("graph:chat-open", { detail: {} }));
  });
  await screen.findByPlaceholderText(/ask/i);
  expect(screen.queryByText("what does u1 own?")).not.toBeInTheDocument();
  expect(storedSessions("u1")[0].messages[0].content).toBe("what does u1 own?");
  expect(storedSessions("u2").flatMap((s) => s.messages)).toEqual([]);
});

test("clicking outside or pressing Escape closes the panel; clicking inside does not", async () => {
  server.use(chatHandler());
  render(
    <>
      <p>page content</p>
      <ChatPanel userId="u1" />
    </>,
  );

  act(() => {
    window.dispatchEvent(new CustomEvent("graph:chat-open", { detail: { message: "hi", context: "x" } }));
  });
  const dialog = await screen.findByRole("dialog", { name: "Ask Vulngraph AI" });

  fireEvent.mouseDown(dialog);
  expect(screen.getByRole("dialog")).toBeInTheDocument();

  fireEvent.mouseDown(screen.getByText("page content"));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

  act(() => {
    window.dispatchEvent(new CustomEvent("graph:chat-open", { detail: { message: "again", context: "y" } }));
  });
  await screen.findByRole("dialog");
  fireEvent.keyDown(document, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
});

test("action validation rejects fragments and non-string filter values", async () => {
  const actions = [
    { kind: "asset", label: "Bad asset", path: "/investigate/assets/a#other" },
    { kind: "finding", label: "Bad finding", path: "/investigate/findings/a#other" },
    { kind: "findings_filter", label: "Bad array", path: "/investigate/findings", params: [] },
    { kind: "findings_filter", label: "Bad value", path: "/investigate/findings", params: { ids: 42 } },
    { kind: "asset", label: "Good asset", path: "/investigate/assets/a#blast-radius" },
  ];
  scriptedChat([sse(actions.map((a) => `event: action\ndata: ${JSON.stringify(a)}\n\n`).join("") + 'data: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("investigate", "asset:a");
  expect(await screen.findByRole("button", { name: /Good asset/ })).toBeInTheDocument();
  for (const label of ["Bad asset", "Bad finding", "Bad array", "Bad value"]) {
    expect(screen.queryByRole("button", { name: new RegExp(label) })).not.toBeInTheDocument();
  }
});

test("the same graph action can be rerun after a manual edit", async () => {
  const query = "MATCH (n) RETURN n LIMIT 1";
  router.pathname = "/investigate/graph";
  router.search = { q: query, autorun: "1" };
  const calls: string[] = [];
  server.use(http.post("/api/graph/cypher", async ({ request }) => {
    calls.push(((await request.json()) as { query: string }).query);
    return HttpResponse.json({ nodes: [], edges: [], rows: [], columns: [], truncated: false });
  }));
  scriptedChat([sse(`event: action\ndata: ${JSON.stringify({ kind: "graph_query", label: "Open graph", path: "/investigate/graph", query })}\n\ndata: {"type":"done"}\n\n`)]);
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><Explore /><ChatPanel userId="u1" /></QueryClientProvider>);
  await waitFor(() => expect(calls).toEqual([query]));
  fireEvent.change(screen.getByDisplayValue(query), { target: { value: "MATCH (x) RETURN x LIMIT 2" } });
  openChat("investigate", "asset:a");
  fireEvent.click(await screen.findByRole("button", { name: /Open graph/ }));
  await waitFor(() => expect(calls).toEqual([query, query]));
  expect(screen.getByDisplayValue(query)).toBeInTheDocument();
});

const draftEvent = (draft: object, terminal = true) => `data: {"type":"text","text":"Review this"}\n\nevent: disposition\ndata: ${JSON.stringify(draft)}\n\n${terminal ? 'data: {"type":"done"}\n\n' : ''}`;

test.each([
  [{ kind: "suppress", reason: "draft", days: 30, finding_id: "f-1" }, "/api/findings/f-1/suppress", { reason: "edited" }],
  [{ kind: "accept_risk", reason: "draft", days: 30, finding_ids: ["f-1"], cluster_key: "cluster", action_class: "modify", plan_digest: "digest" }, "/api/queue/resolve", { verdict: "risk_accepted", note: "edited", plan_digest: "digest" }],
  [{ kind: "compliance_exception", reason: "draft", days: 30, control_id: "c-1", check_id: "check-1", resource_id: "r-1" }, "/api/compliance/exceptions", { reason: "edited", control_id: "c-1", check_id: "check-1", resource_id: "r-1" }],
])("only confirms the %s draft on click", async (draft, endpoint, expected) => {
  let payload: unknown;
  server.use(http.get("/api/auth/me", () => HttpResponse.json({ id: "u1", role: "admin" })), http.post(endpoint, async ({ request }) => { payload = await request.json(); return HttpResponse.json({}); }));
  scriptedChat([sse(draftEvent(draft))]);
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><ChatPanel userId="u1" /></QueryClientProvider>);
  openChat("draft it", "subject");
  const confirm = await screen.findByRole("button", { name: "Confirm & Apply" });
  expect(payload).toBeUndefined();
  fireEvent.change(screen.getByLabelText("Reason / Rationale"), { target: { value: "edited" } });
  fireEvent.click(confirm);
  await screen.findByText(/Applied ✓/);
  expect(payload).toMatchObject(expected);
  if (draft.kind !== "accept_risk") expect((payload as { expires_at: string }).expires_at).toBeTruthy();
});

test("a viewer cannot apply, and an interrupted stream cannot create a card", async () => {
  server.use(http.get("/api/auth/me", () => HttpResponse.json({ id: "u1", role: "viewer" })));
  const draft = { kind: "suppress", reason: "draft", days: 30, finding_id: "f-1" };
  scriptedChat([sse(draftEvent(draft)), sse(draftEvent(draft, false))]);
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><ChatPanel userId="u1" /></QueryClientProvider>);
  openChat("draft it", "subject");
  expect(await screen.findByText("Admin role required to apply")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Confirm & Apply" })).not.toBeInTheDocument();
  openChat("another", "other");
  await screen.findByText(/cut off before it finished/);
  expect(screen.queryByText("Admin role required to apply")).not.toBeInTheDocument();
});

test("a changed plan shows the real error without claiming it applied", async () => {
  server.use(http.get("/api/auth/me", () => HttpResponse.json({ id: "u1", role: "admin" })), http.post("/api/queue/resolve", () => HttpResponse.json({ detail: "the plan changed" }, { status: 409 })));
  scriptedChat([sse(draftEvent({ kind: "accept_risk", reason: "draft", days: 30, finding_ids: ["f-1"], cluster_key: "c", action_class: "modify", plan_digest: "digest" }))]);
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><ChatPanel userId="u1" /></QueryClientProvider>);
  openChat("draft it", "subject");
  fireEvent.click(await screen.findByRole("button", { name: "Confirm & Apply" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the plan changed");
  expect(screen.queryByText(/Applied ✓/)).not.toBeInTheDocument();
});

test("width choice is per-user and survives remount", async () => {
  const first = render(<ChatPanel userId="u1" />);
  fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
  fireEvent.click(screen.getByRole("button", { name: "Cycle chat width" }));
  expect(screen.getByRole("button", { name: "Cycle chat width" })).toHaveTextContent("Wide");
  first.unmount();
  render(<ChatPanel userId="u1" />);
  fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
  expect(screen.getByRole("button", { name: "Cycle chat width" })).toHaveTextContent("Wide");
});

test.each(["pointerup", "pointercancel"])("resize captures the pointer and releases on %s", async (end) => {
  render(<ChatPanel userId="u1" />);
  openChat("investigate", "asset:a");
  const handle = await screen.findByRole("separator", { name: "Resize chat" });
  const capture = vi.fn();
  const release = vi.fn();
  Object.assign(handle, { setPointerCapture: capture, hasPointerCapture: () => true, releasePointerCapture: release });
  const down = new Event("pointerdown", { bubbles: true });
  Object.defineProperty(down, "pointerId", { value: 42 });
  fireEvent(handle, down);
  expect(capture).toHaveBeenCalledWith(42);
  fireEvent(window, new Event(end, { bubbles: true }));
  expect(release).toHaveBeenCalledWith(42);
});
