import { http, HttpResponse } from "msw";
import { render, waitFor, act, screen, fireEvent } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { ChatPanel } from "./ChatPanel";
import * as api from "../lib/api";
import { Explore } from "../routes/Explore";
import { QueryClientProvider } from "@tanstack/react-query";
import { createQueryClient } from "../lib/queryClient";

const router = vi.hoisted(() => ({ navigate: vi.fn(), pathname: "/home", search: {} as Record<string, unknown> }));
vi.mock("@tanstack/react-router", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tanstack/react-router")>()),
  Link: ({ to, params, children, className }: { to: string; params?: { id: string }; children: React.ReactNode; className?: string }) => <a href={params ? to.replace("$id", encodeURIComponent(params.id)) : to} className={className}>{children}</a>,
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


test("tool steps are rendered and persisted after completion", async () => {
  scriptedChat([sse('event: tool_start\ndata: {"id":"t1","name":"investigate_resource","target":"asset-a"}\n\nevent: tool_done\ndata: {"id":"t1","name":"investigate_resource","target":"asset-a","ok":true,"duration_ms":42,"summary":"Found evidence"}\n\ndata: {"type":"text","text":"Done"}\n\ndata: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("investigate", "asset:a");
  fireEvent.click(await screen.findByText("Checked 1 source"));
  expect(screen.getByText(/investigate resource/)).toHaveTextContent("asset-a · 42ms");
  expect(screen.getByText("Found evidence")).toBeInTheDocument();
  await waitFor(() => expect(localStorage.getItem("graph.chat.u1.sessions")).toContain('"duration_ms":42'));
});

test("retry replaces the failed response without duplicating the user message", async () => {
  const bodies = scriptedChat([sse('data: {"type":"error","message":"failed"}\n\n'), sse('data: {"type":"text","text":"recovered"}\n\ndata: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("Try this", "asset:a");
  fireEvent.click(await screen.findByRole("button", { name: "Retry" }));
  expect(await screen.findByText("recovered")).toBeInTheDocument();
  expect(bodies[1].messages).toEqual([{ role: "user", content: "Try this" }]);
  expect(screen.getAllByText("Try this")).toHaveLength(1);
});

test("context chip starts a general thread that remains unscoped", async () => {
  const bodies = scriptedChat([sse('data: {"type":"done"}\n\n'), sse('data: {"type":"done"}\n\n'), sse('data: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("first", "finding:example");
  fireEvent.click(await screen.findByRole("button", { name: "New general chat" }));
  const input = screen.getByPlaceholderText(/Ask about/);
  fireEvent.change(input, { target: { value: "general" } });
  fireEvent.click(screen.getByRole("button", { name: "Ask" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect((bodies[1] as ChatBody & { context?: string }).context).toBeUndefined();
  await waitFor(() => expect(screen.getByRole("button", { name: "Ask" })).toBeInTheDocument());
  fireEvent.change(input, { target: { value: "follow up" } });
  fireEvent.click(screen.getByRole("button", { name: "Ask" }));
  await waitFor(() => expect(bodies).toHaveLength(3));
  expect((bodies[2] as ChatBody & { context?: string }).context).toBeUndefined();
});

test("shows a jump control when the reader scrolls away from the bottom", async () => {
  server.use(chatHandler());
  render(<ChatPanel userId="u1" />);
  openChat("hello", "asset:a");
  await screen.findByText("ok");
  const scroller = screen.getByLabelText("Chat messages");
  Object.defineProperties(scroller, { scrollHeight: { configurable: true, value: 1000 }, clientHeight: { configurable: true, value: 200 }, scrollTop: { configurable: true, writable: true, value: 0 } });
  fireEvent.scroll(scroller);
  fireEvent.click(screen.getByRole("button", { name: "Jump to bottom ↓" }));
  expect(screen.queryByRole("button", { name: "Jump to bottom ↓" })).not.toBeInTheDocument();
});

test.each([
  ["/investigate/findings/f%2Fone", "[User is viewing finding: f/one] ", "Explain this finding"],
  ["/decisions", "[User is on the Decisions tab] ", "Which proposals need approval?"],
  ["/compliance", "[User is on the Compliance tab] ", "Summarize compliance coverage"],
  ["/investigate/drift", "[User is on the Drift tab] ", "What changed recently?"],
  ["/investigate/cost", "[User is on the Cost tab] ", "Where can I reduce costs?"],
  ["/investigate/dspm", "[User is on the DSPM/Data tab] ", "Where is sensitive data exposed?"],
  ["/investigate/identity", "[User is on the Identity tab] ", "Which identities need attention?"],
  ["/settings", "[User is on the Settings tab] ", "Summarize my security posture"],
  ["/scans", undefined, "Summarize my security posture"],
])("scopes a new thread for %s", async (path, context, suggestion) => {
  router.pathname = path;
  const bodies = scriptedChat([sse('data: {"type":"done"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
  fireEvent.click(await screen.findByRole("button", { name: suggestion }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect((bodies[0] as ChatBody & { context?: string }).context).toBe(context);
});

test("shows active tools while streaming and does not scroll a reader away from history", async () => {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const enc = new TextEncoder();
  server.use(http.post("/api/chat", () => new HttpResponse(new ReadableStream({ start(c) { controller = c; c.enqueue(enc.encode('event: tool_start\ndata: {"id":"1","name":"investigate_resource"}\n\n')); } }), { headers: { "Content-Type": "text/event-stream" } })));
  const scroll = vi.fn();
  const old = HTMLElement.prototype.scrollIntoView;
  HTMLElement.prototype.scrollIntoView = scroll;
  try {
    render(<ChatPanel userId="u1" />);
    openChat("look", "asset:a");
    expect(await screen.findByText("investigate_resource")).toBeInTheDocument();
    const scroller = screen.getByLabelText("Chat messages");
    Object.defineProperties(scroller, { scrollHeight: { configurable: true, value: 1000 }, clientHeight: { configurable: true, value: 200 }, scrollTop: { configurable: true, writable: true, value: 0 } });
    fireEvent.scroll(scroller);
    scroll.mockClear();
    act(() => controller.enqueue(enc.encode('event: tool_done\ndata: {"id":"1","name":"investigate_resource","ok":false,"summary":"Unavailable"}\n\ndata: {"type":"text","text":"partial"}\n\ndata: {"type":"done"}\n\n')));
    expect(await screen.findByText("partial")).toBeInTheDocument();
    expect(scroll).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Checked 1 source"));
    expect(screen.getByLabelText("Failed")).toBeInTheDocument();
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
  } finally { HTMLElement.prototype.scrollIntoView = old; }
});

test("an earlier failed turn can be retried without deleting later turns", async () => {
  const bodies = scriptedChat([
    sse('data: {"type":"error","message":"failed"}\n\n'),
    sse('data: {"type":"text","text":"later reply"}\n\ndata: {"type":"done"}\n\n'),
    sse('data: {"type":"text","text":"retry reply"}\n\ndata: {"type":"done"}\n\n'),
  ]);
  render(<ChatPanel userId="u1" />);
  openChat("first question", "asset:a");
  await screen.findByRole("button", { name: "Retry" });
  const input = screen.getByPlaceholderText(/Ask about/);
  fireEvent.change(input, { target: { value: "later question" } });
  fireEvent.click(screen.getByRole("button", { name: "Ask" }));
  await screen.findByText("later reply");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("retry reply")).toBeInTheDocument();
  expect(screen.getByText("later reply")).toBeInTheDocument();
  expect(bodies[2].messages).toEqual([{ role: "user", content: "first question" }]);
  expect(screen.getAllByText("first question")).toHaveLength(1);
});

test("jump to bottom clears on session switch and a new message", async () => {
  server.use(chatHandler());
  render(<ChatPanel userId="u1" />);
  openChat("first", "asset:a");
  await screen.findByText("ok");
  fireEvent.click(screen.getByTitle("New chat"));
  const scroller = screen.getByLabelText("Chat messages");
  Object.defineProperties(scroller, { scrollHeight: { configurable: true, value: 1000 }, clientHeight: { configurable: true, value: 200 }, scrollTop: { configurable: true, writable: true, value: 0 } });
  fireEvent.scroll(scroller);
  expect(screen.getByRole("button", { name: /Jump to bottom/ })).toBeInTheDocument();
  fireEvent.click(screen.getByTitle("Conversation history"));
  fireEvent.click(screen.getByText("first"));
  expect(screen.queryByRole("button", { name: /Jump to bottom/ })).not.toBeInTheDocument();
  fireEvent.scroll(scroller);
  expect(screen.getByRole("button", { name: /Jump to bottom/ })).toBeInTheDocument();
  fireEvent.change(screen.getByPlaceholderText(/Ask about/), { target: { value: "another" } });
  fireEvent.click(screen.getByRole("button", { name: "Ask" }));
  expect(screen.queryByRole("button", { name: /Jump to bottom/ })).not.toBeInTheDocument();
  await screen.findByText("another");
});

test("aborted retry keeps its error and draft without showing zero sources", async () => {
  const encoder = new TextEncoder();
  scriptedChat([sse('data: {"type":"error","message":"failed"}\n\n')]);
  const original = api.streamPost;
  const spy = vi.spyOn(api, "streamPost").mockImplementationOnce(original).mockImplementationOnce(async (_path, _body, options) =>
    new ReadableStream({ start(c) {
      c.enqueue(encoder.encode('event: tool_start\ndata: {"id":"1","name":"list_notes"}\n\n'));
      options?.signal?.addEventListener("abort", () => c.error(new DOMException("Stopped", "AbortError")));
    } }));
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await screen.findByRole("button", { name: "Retry" });
    const input = screen.getByPlaceholderText(/Ask about/);
    fireEvent.change(input, { target: { value: "unsent draft" } });
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByText("list_notes");
    expect(input).toHaveValue("unsent draft");
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    expect(await screen.findByText(/Stopped/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.queryByText(/Checked 0 sources/)).not.toBeInTheDocument();
    expect(input).toHaveValue("unsent draft");
  } finally { spy.mockRestore(); }
});

test("a tool interrupted by an error does not show an empty disclosure", async () => {
  scriptedChat([sse('event: tool_start\ndata: {"id":"1","name":"list_notes"}\n\ndata: {"type":"error","message":"failed"}\n\n')]);
  render(<ChatPanel userId="u1" />);
  openChat("first", "asset:a");
  expect(await screen.findByRole("alert")).toHaveTextContent("failed");
  expect(screen.queryByText(/Checked 0 sources/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
});

function controlledStreams() {
  const bodies: ChatBody[] = [];
  const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
  const spy = vi.spyOn(api, "streamPost").mockImplementation(async (_path, body, options) => {
    bodies.push(body as ChatBody);
    return new ReadableStream({ start(controller) {
      controllers.push(controller);
      options?.signal?.addEventListener("abort", () => controller.error(new DOMException("Stopped", "AbortError")));
    } });
  });
  const finish = (index: number, text = "reply") => act(() => controllers[index].enqueue(new TextEncoder().encode(`data: ${JSON.stringify({ type: "text", text })}\n\ndata: {"type":"done"}\n\n`)));
  const fail = (index: number) => act(() => controllers[index].enqueue(new TextEncoder().encode('data: {"type":"error","message":"failed"}\n\n')));
  return { bodies, controllers, finish, fail, spy };
}

function typeAndEnter(text: string) {
  const input = screen.getByPlaceholderText(/Ask about/);
  fireEvent.change(input, { target: { value: text } });
  fireEvent.keyDown(input, { key: "Enter" });
}

test("queues multiple messages and chat-open events and drains them in order", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("second");
    typeAndEnter("third");
    openChat("fourth", "asset:a");
    expect(screen.getByText("Queued (3)")).toBeInTheDocument();
    expect(screen.getByPlaceholderText(/Ask about/)).toHaveValue("");
    stream.finish(0, "one");
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages.map((m) => m.content)).toEqual(["first", "one", "second"]);
    stream.finish(1, "two");
    await waitFor(() => expect(stream.bodies).toHaveLength(3));
    expect(stream.bodies[2].messages.at(-1)?.content).toBe("third");
    stream.finish(2, "three");
    await waitFor(() => expect(stream.bodies).toHaveLength(4));
    expect(stream.bodies[3].messages.at(-1)?.content).toBe("fourth");
    stream.finish(3);
  } finally { stream.spy.mockRestore(); }
});

test.each(["stop", "error"])("%s pauses the queue; edit, remove and send next keep remaining messages", async (how) => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("second");
    typeAndEnter("third");
    typeAndEnter("fourth");
    fireEvent.click(screen.getAllByRole("button", { name: "Edit queued message" })[1]);
    expect(screen.getByPlaceholderText(/Ask about/)).toHaveValue("third");
    fireEvent.keyDown(screen.getByPlaceholderText(/Ask about/), { key: "Enter" });
    fireEvent.click(screen.getAllByRole("button", { name: "Remove queued message" })[1]);
    if (how === "stop") fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    else stream.fail(0);
    fireEvent.click(await screen.findByRole("button", { name: "Send next" }));
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages.at(-1)?.content).toBe("second");
    stream.finish(1);
    await waitFor(() => expect(stream.bodies).toHaveLength(3));
    expect(stream.bodies[2].messages.at(-1)?.content).toBe("third");
    stream.finish(2);
  } finally { stream.spy.mockRestore(); }
});

test("uploads, drops and pastes files, renders compact pills and preserves contents in history", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
    const file = new File(['{"hello":true}'], "config.json", { type: "application/json" });
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [file] } });
    await screen.findByText(/config.json · 14 B/);
    const dialog = screen.getByRole("dialog");
    const dropped = new File(["key: value"], "config.yaml", { type: "application/yaml" });
    fireEvent.dragEnter(dialog, { dataTransfer: { types: ["Files"], files: [dropped] } });
    expect(screen.getByText("Drop text files to attach")).toBeInTheDocument();
    fireEvent.drop(dialog, { dataTransfer: { types: ["Files"], files: [dropped] } });
    await screen.findByText(/config.yaml · 10 B/);
    fireEvent.paste(screen.getByPlaceholderText(/Ask about/), { clipboardData: { files: [new File(["secret\0"], "binary.txt", { type: "text/plain" })] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("Binary files aren't supported");
    typeAndEnter("inspect");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    expect(stream.bodies[0].messages[0].content).toBe('inspect\n\n<attached_file name="config.json">\n{"hello":true}\n</attached_file>\n\n<attached_file name="config.yaml">\nkey: value\n</attached_file>');
    expect(screen.queryByText('{"hello":true}')).not.toBeInTheDocument();
    stream.finish(0);
    await screen.findByRole("button", { name: "Regenerate" });
    typeAndEnter("follow up");
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages[0].content).toContain('{"hello":true}');
    stream.finish(1);
    await waitFor(() => expect(localStorage.getItem("graph.chat.u1.sessions")).toContain('config.json'));
  } finally { stream.spy.mockRestore(); }
});

test("regenerate and editing resend the intended branch", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    stream.finish(0, "old response");
    fireEvent.click(await screen.findByRole("button", { name: "Regenerate" }));
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages).toEqual([{ role: "user", content: "first" }]);
    stream.finish(1, "new response");
    await screen.findByText("new response");
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.getByPlaceholderText(/Ask about/)).toHaveValue("first");
    typeAndEnter("edited");
    await waitFor(() => expect(stream.bodies).toHaveLength(3));
    expect(stream.bodies[2].messages).toEqual([{ role: "user", content: "edited" }]);
    expect(screen.queryByText("new response")).not.toBeInTheDocument();
    stream.finish(2);
  } finally { stream.spy.mockRestore(); }
});

test("Escape stops a stream before closing an idle panel", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("queued");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(await screen.findByRole("button", { name: "Send next" })).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  } finally { stream.spy.mockRestore(); }
});

test("a stopped queue stays paused after an unrelated new turn", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("queued");
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await screen.findByRole("button", { name: "Send next" });
    typeAndEnter("new turn");
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    stream.finish(1);
    await screen.findByRole("button", { name: "Send next" });
    expect(stream.bodies).toHaveLength(2);
    expect(screen.getByText("queued")).toBeInTheDocument();
  } finally { stream.spy.mockRestore(); }
});

test("queues stay with their session when switching during a stream", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("first followup");
    fireEvent.click(screen.getByTitle("New chat"));
    typeAndEnter("other session");
    expect(screen.getByText("Queued (1)")).toBeInTheDocument();
    stream.finish(0, "first answer");
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages.map((m) => m.content)).toEqual(["first", "first answer", "first followup"]);
    stream.finish(1);
    await waitFor(() => expect(stream.bodies).toHaveLength(3));
    expect(stream.bodies[2].messages).toEqual([{ role: "user", content: "other session" }]);
    stream.finish(2);
  } finally { stream.spy.mockRestore(); }
});

test("oversized attachments are rejected inline and a queued edit cannot overwrite a draft", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    typeAndEnter("queued");
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [new File(["x".repeat(65537)], "large.log", { type: "text/plain" })] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("large.log exceeds the 64 KB per-file limit");
    fireEvent.change(screen.getByPlaceholderText(/Ask about/), { target: { value: "draft" } });
    expect(screen.getByRole("button", { name: "Edit queued message" })).toBeDisabled();
    expect(screen.getByPlaceholderText(/Ask about/)).toHaveValue("draft");
  } finally { stream.spy.mockRestore(); }
});

test("attachment-only queued turns survive a stop and remain editable after reload", async () => {
  const stream = controlledStreams();
  try {
    const view = render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [new File(["hello"], "notes.txt", { type: "text/plain" })] } });
    await screen.findByRole("button", { name: "Remove notes.txt" });
    fireEvent.keyDown(screen.getByPlaceholderText(/Ask about/), { key: "Enter" });
    expect(screen.getByLabelText("Queued messages")).toHaveTextContent("notes.txt");
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    fireEvent.click(await screen.findByRole("button", { name: "Send next" }));
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages.at(-1)?.content).toBe('\n\n<attached_file name="notes.txt">\nhello\n</attached_file>');
    stream.finish(1);
    await waitFor(() => expect(localStorage.getItem("graph.chat.u1.sessions")).toContain('"content":"hello"'));
    view.unmount();
    render(<ChatPanel userId="u1" />);
    fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
    expect(screen.getByText(/notes.txt · 5 B/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Edit" }).at(-1)!);
    expect(screen.getByRole("button", { name: "Remove notes.txt" })).toBeInTheDocument();
  } finally { stream.spy.mockRestore(); }
});

test("drains an inactive session queued while another session streams", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    fireEvent.click(screen.getByTitle("New chat"));
    typeAndEnter("queued in second");
    fireEvent.click(screen.getByTitle("New chat"));
    stream.finish(0);
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages.at(-1)?.content).toBe("queued in second");
    stream.finish(1);
  } finally { stream.spy.mockRestore(); }
});

test("retries quota failures without attachment contents while retaining live content", async () => {
  const stream = controlledStreams();
  const original = Storage.prototype.setItem;
  const save = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
    if (key.endsWith(".sessions") && value.includes("secret attachment")) throw new DOMException("full", "QuotaExceededError");
    original.call(this, key, value);
  });
  try {
    render(<ChatPanel userId="u1" />);
    fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [new File(["secret attachment"], "note.txt", { type: "text/plain" })] } });
    await screen.findByRole("button", { name: "Remove note.txt" });
    typeAndEnter("inspect");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    stream.finish(0);
    await waitFor(() => expect(localStorage.getItem("graph.chat.u1.sessions")).toContain('"name":"note.txt"'));
    expect(localStorage.getItem("graph.chat.u1.sessions")).not.toContain("secret attachment");
    typeAndEnter("follow up");
    await waitFor(() => expect(stream.bodies).toHaveLength(2));
    expect(stream.bodies[1].messages[0].content).toContain("secret attachment");
    stream.finish(1);
  } finally { save.mockRestore(); stream.spy.mockRestore(); }
});

test("rejects oversized UTF-8 input combined with attachments without clearing the draft", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [new File(["file data"], "note.txt", { type: "text/plain" })] } });
    await screen.findByRole("button", { name: "Remove note.txt" });
    typeAndEnter("é".repeat(95_000));
    expect(screen.getByRole("alert")).toHaveTextContent("190,000 byte limit");
    expect(screen.getByPlaceholderText(/Ask about/)).toHaveValue("é".repeat(95_000));
    expect(stream.bodies).toHaveLength(0);
  } finally { stream.spy.mockRestore(); }
});


test("editing a message clears stale attachment errors", async () => {
  const stream = controlledStreams();
  try {
    render(<ChatPanel userId="u1" />);
    openChat("first", "asset:a");
    await waitFor(() => expect(stream.bodies).toHaveLength(1));
    stream.finish(0);
    await screen.findByRole("button", { name: "Edit" });
    fireEvent.change(screen.getByLabelText("Choose attachments"), { target: { files: [new File(["x".repeat(65537)], "large.log", { type: "text/plain" })] } });
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  } finally { stream.spy.mockRestore(); }
});
