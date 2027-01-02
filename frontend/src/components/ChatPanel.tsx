import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Copy, Network, Paperclip, Plus, Square, X } from "lucide-react";
import { useNavigate, useRouterState } from "@tanstack/react-router";
import { MessageCircle as MsgIcon } from "./icons";
import { renderMarkdown } from "../lib/markdown";
import { readEventStream } from "../lib/sse";
import { streamPost } from "../lib/api";
import { copyText } from "../lib/clipboard";
import { DispositionCard, isDisposition, type Disposition } from "./DispositionCard";
import { openChatStore, type ChatStore } from "../lib/chatStorage";
import { attachmentSize, readAttachments, withAttachments, type ChatAttachment } from "../lib/chatAttachments";

// ── ChatPanel — Ask Vulngraph AI ────────────────────────────────────────────────
// Full-height slide-out panel. Streams SSE from POST /api/chat.
// Sessions stored per user in localStorage (lib/chatStorage); multiple
// conversations, clear per session.

const MAX_PER_SESSION = 100;

type Role = "user" | "assistant";

interface ChatAction {
  kind: "graph_query" | "findings_filter" | "finding" | "asset" | "compliance" | "review_queue" | "drift";
  label: string;
  path: string;
  query?: string;
  params?: Record<string, string>;
}

interface ChatToolStep {
  id: string; name: string; target?: string; ok?: boolean; duration_ms?: number; summary?: string;
}

interface Message {
  id: string;
  role: Role;
  content: string;
  attachments?: ChatAttachment[];
  streaming?: boolean;
  // error marks a failed assistant turn (content holds any partial text).
  // Failed turns are shown but never resent as conversation history.
  error?: string;
  actions?: ChatAction[];
  dispositions?: Disposition[];
  tools?: ChatToolStep[];
}

interface QueuedMessage { id: string; text: string; attachments: ChatAttachment[]; editId?: string }

interface Session {
  id: string;
  title: string;     // first user message, truncated
  messages: Message[];
  updatedAt: number;
  // context is the page/finding/asset the session is bound to (set when opened
  // from a detail view). Sent with every request so follow-ups keep it.
  context?: string;
  general?: boolean;
}

// ── Persistence ───────────────────────────────────────────────────────────────

function loadSessions(store: ChatStore): Session[] {
  try {
    const raw = JSON.parse(store.load("sessions") ?? "[]");
    return Array.isArray(raw) ? raw : [];
  } catch { return []; }
}

function saveSessions(store: ChatStore, sessions: Session[]) {
  // Strip streaming flags before persisting.
  const clean = sessions.map((s) => ({
    ...s,
    messages: s.messages
      .filter((m) => !m.streaming)
      .slice(-MAX_PER_SESSION)
      .map(({ id, role, content, attachments, error, actions, dispositions, tools }) => ({ id, role, content, attachments, error, actions, dispositions, tools: tools?.filter((t) => t.ok !== undefined) })),
  }));
  const withoutContents = () => clean.map((s) => ({
    ...s,
    messages: s.messages.map((m) => ({ ...m, attachments: m.attachments?.map(({ name, size }) => ({ name, size })) })),
  }));
  const serialized = JSON.stringify(clean);
  try {
    store.save("sessions", serialized.length > 1_500_000 ? JSON.stringify(withoutContents()) : serialized);
  } catch {
    try { store.save("sessions", JSON.stringify(withoutContents())); } catch { /* History stays in memory. */ }
  }
}

// toHistory is what a new turn resends as context: never a failed turn and
// never a blank one (a turn stopped before any text) — the backend drops
// those anyway, and the error text is not something the assistant said.
function toHistory(messages: Message[]): Array<{ role: Role; content: string }> {
  return messages
    .filter((m) => !m.error && !m.streaming && (m.content.trim() !== "" || !!m.attachments?.length))
    .map(({ role, content, attachments }) => ({ role, content: withAttachments(content, attachments) }));
}

function uid() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().replace(/-/g, "").slice(0, 12);
  }
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

function newSession(): Session {
  return { id: uid(), title: "New chat", messages: [], updatedAt: Date.now() };
}

// ── Typing cursor ─────────────────────────────────────────────────────────────
function Cursor() {
  return (
    <span aria-hidden="true" style={{
      display: "inline-block", width: "2px", height: "0.85em",
      background: "var(--graph-teal)", borderRadius: "1px",
      verticalAlign: "text-bottom", marginLeft: "2px",
      animation: "chat-cursor-blink 0.8s step-end infinite",
    }} />
  );
}

// ── CopyButton ────────────────────────────────────────────────────────────────
function CopyButton({ text, title = "Copy response" }: { text: string; title?: string }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    void copyText(text).then((ok) => {
      if (!ok) return;
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  }
  return (
    <button
      onClick={copy}
      title={title}
      aria-label={title}
      style={{
        display: "flex", alignItems: "center", justifyContent: "center",
        width: "22px", height: "22px", borderRadius: "4px",
        border: "1px solid var(--graph-border)",
        background: "transparent", color: "var(--graph-text-3)",
        cursor: "pointer", transition: "all 0.15s ease", flexShrink: 0,
      }}
      onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-surface-3)"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text)"; }}
      onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "transparent"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text-3)"; }}
    >
      {copied ? <Check style={{ width: "11px", height: "11px" }} /> : <Copy style={{ width: "11px", height: "11px" }} />}
    </button>
  );
}

// ── Main component ────────────────────────────────────────────────────────────
function suggestions(path: string): string[] {
  if (path.startsWith("/decisions")) return ["Which proposals need approval?", "Summarize recent decisions"];
  if (path.startsWith("/investigate/drift")) return ["What changed recently?", "Which drift needs attention?"];
  if (path.startsWith("/investigate/cost")) return ["Where can I reduce costs?", "Which resources cost the most?"];
  if (path.startsWith("/investigate/dspm")) return ["Where is sensitive data exposed?", "Summarize data risks"];
  if (path.startsWith("/investigate/identity")) return ["Which identities need attention?", "Show privilege escalation paths"];
  if (path.startsWith("/investigate/graph")) return ["What attack paths should I investigate?", "Show internet-exposed assets"];
  if (/\/findings\/[^/]+/.test(path)) return ["Explain this finding", "What should I check first?"];
  if (path.includes("/findings")) return ["Which findings need attention first?", "Show critical findings"];
  if (/\/assets\/[^/]+/.test(path)) return ["Investigate this asset", "What can this asset reach?"];
  if (path.includes("/compliance")) return ["Summarize compliance coverage", "Which controls are failing?"];
  return ["What are my highest-risk internet-exposed assets?", "Which IAM roles have privilege escalation paths?", "Summarize my security posture"];
}

function isAction(value: unknown): value is ChatAction {
  if (!value || typeof value !== "object") return false;
  const a = value as Record<string, unknown>;
  if (typeof a.label !== "string" || typeof a.path !== "string") return false;
  if (a.kind === "graph_query") return a.path === "/investigate/graph" && typeof a.query === "string" && !!a.query.trim();
  if (a.kind === "findings_filter") return a.path === "/investigate/findings" && typeof a.params === "object" && a.params !== null && !Array.isArray(a.params) && Object.values(a.params).every((v) => typeof v === "string");
  if (a.kind === "finding") return /^\/investigate\/findings\/[^/#]+$/.test(a.path);
  if (a.kind === "asset") return /^\/investigate\/assets\/[^/#]+(?:#blast-radius)?$/.test(a.path);
  if (a.kind === "review_queue") return a.path === "/decisions";
  if (a.kind === "drift") return a.path === "/investigate/drift";
  return a.kind === "compliance" && a.path === "/compliance";
}

// ChatPanel holds one user's conversations. AppShell keys it by userId, so a
// different user signing in remounts it with that user's own history.
export function ChatPanel({ userId }: { userId: string }) {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const search = useRouterState({ select: (s) => s.location.search as Record<string, unknown> });
  const [open, setOpen]       = useState(false);
  const [showSessions, setShowSessions] = useState(false);
  const [store] = useState(() => openChatStore(userId));
  const [widthMode, setWidthMode] = useState<"normal" | "wide" | "expanded">(() => { const v = store.load("width"); return v === "wide" || v === "expanded" ? v : "normal"; });
  const [customWidth, setCustomWidth] = useState<number | null>(null);
  const [sessions, setSessions]         = useState<Session[]>(() => loadSessions(store));
  const [activeId, setActiveId]         = useState<string | null>(() => store.load("active"));
  const [input, setInput]     = useState("");
  const [attachments, setAttachments] = useState<ChatAttachment[]>([]);
  const [attachmentErrors, setAttachmentErrors] = useState<string[]>([]);
  const [readingFiles, setReadingFiles] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [editing, setEditing] = useState<{ sessionId: string; messageId: string } | null>(null);
  const [queues, setQueues] = useState<Record<string, QueuedMessage[]>>({});
  const queuesRef = useRef(queues);
  const pausedRef = useRef<Record<string, boolean>>({});
  const [drainId, setDrainId] = useState<string | null>(null);
  const busyRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const dragDepthRef = useRef(0);
  const attachmentReadRef = useRef(Promise.resolve());
  const pendingReadsRef = useRef(0);
  const attachmentsRef = useRef(attachments);
  const composerVersionRef = useRef(0);
  const [streaming, setStreaming] = useState(false);
  const [unread, setUnread]   = useState(0);
  const panelRef = useRef<HTMLDivElement>(null);
  const fabRef   = useRef<HTMLButtonElement>(null);
  const stopResizeRef = useRef<(() => void) | null>(null);
  useEffect(() => () => { stopResizeRef.current?.(); }, []);

  const bottomRef   = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);
  const [showJump, setShowJump] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const abortRef    = useRef<AbortController | null>(null);
  useEffect(() => () => { abortRef.current?.abort(); }, []);
  // Keep a ref to current messages to avoid stale closure in send()
  const sessionsRef = useRef(sessions);
  function updateSessions(next: Session[] | ((previous: Session[]) => Session[])) {
    const value = typeof next === "function" ? next(sessionsRef.current) : next;
    sessionsRef.current = value;
    setSessions(value);
  }
  // Pending message from chat-open events — sent once the panel is open and send is live
  const pendingMsgRef = useRef<string | null>(null);
  const pendingCtxRef = useRef<string | null>(null); // page/finding context from graph:chat-open
  const openRef       = useRef(false);
  const sendRef       = useRef<(text: string) => void>(() => {});
  useEffect(() => { openRef.current = open; if (!open) stopResizeRef.current?.(); }, [open]);
  const activeIdRef   = useRef<string | null>(activeId);
  useEffect(() => { activeIdRef.current = activeId; }, [activeId]);

  // Derive active session
  const activeSession = sessions.find((s) => s.id === activeId) ?? null;
  const messages = activeSession?.messages ?? [];

  // Scroll on new messages
  useEffect(() => {
    if (pinnedRef.current) bottomRef.current?.scrollIntoView?.({ behavior: "auto" });
  }, [messages, open]);

  // Focus + clear unread on open; also fire any pending auto-send. Gated on
  // activeId so the send always has a session to write into — the session is
  // created by a separate [open, activeId] effect, and firing before it commits
  // dropped the message (the Verify / Ask AI one-click race).
  useEffect(() => {
    if (!open) return;
    setUnread(0);
    const pending = pendingMsgRef.current;
    if (pending && activeId) {
      pendingMsgRef.current = null;
      // sendRef is always current (updated after send is declared below)
      setTimeout(() => sendRef.current(pending), 0);
    } else if (!pending) {
      setTimeout(() => textareaRef.current?.focus(), 60);
    }
  }, [open, activeId]);

  // Persist sessions
  useEffect(() => {
    if (!streaming) saveSessions(store, sessions);
  }, [store, streaming, sessions]);
  useEffect(() => { store.save("active", activeId); }, [store, activeId]);

  // Click outside the panel or press Escape to close it. The launcher button is
  // excluded so its own click toggles instead of closing and reopening. Closing
  // keeps the session and any in-flight reply.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (panelRef.current?.contains(target) || fabRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (busyRef.current) abortRef.current?.abort();
        else setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  useEffect(() => { store.save("width", widthMode); }, [store, widthMode]);

  // External open+auto-send (from asset rows, detail panels, finding clusters, etc.)
  useEffect(() => {
    function onChatOpen(e: Event) {
      const detail = (e as CustomEvent<{ message?: string; context?: string; wide?: boolean }>).detail;
      if (detail?.wide) { setWidthMode("wide"); setCustomWidth(null); }
      let switched = false;
      if (detail?.context) {
        // Each subject gets its own thread: continue the active session only if
        // it's already bound to this exact subject (or is still blank); any other
        // subject starts a fresh session so contexts never bleed across threads.
        const cur = sessionsRef.current.find((s) => s.id === activeIdRef.current);
        const sameSubject = cur?.context === detail.context;
        const blank = cur && !cur.context && cur.messages.length === 0;
        if (!sameSubject && !blank) {
          const s = { ...newSession(), context: detail.context };
          pendingCtxRef.current = null;
          updateSessions((prev) => [...prev, s]);
          activeIdRef.current = s.id;
          setActiveId(s.id);
          switched = true;
        }
        if (!switched && !sameSubject) pendingCtxRef.current = detail.context;
      }
      if (switched || detail?.message) {
        pinnedRef.current = true;
        setShowJump(false);
      }
      if (detail?.message) {
        if (openRef.current && !switched) {
          // Panel already open on the right session — send immediately via current ref
          sendRef.current(detail.message);
        } else {
          // Store message; the open-effect fires it once the panel is open, the
          // session switch has committed, and send is current.
          pendingMsgRef.current = detail.message;
        }
      }
      setOpen(true);
    }
    window.addEventListener("graph:chat-open", onChatOpen);
    return () => window.removeEventListener("graph:chat-open", onChatOpen);
  }, []);

  // Ensure there's always an active session when opening
  useEffect(() => {
    if (open && !activeId) {
      const existing = sessionsRef.current;
      if (existing.length > 0) {
        setActiveId(existing[existing.length - 1].id);
        activeIdRef.current = existing[existing.length - 1].id;
      } else {
        const s = newSession();
        updateSessions([s]);
        activeIdRef.current = s.id;
        setActiveId(s.id);
      }
    }
  }, [open, activeId]);

  function startNewSession(general = false) {
    pendingCtxRef.current = null;
    pinnedRef.current = true;
    setShowJump(false);
    const s = { ...newSession(), general };
    updateSessions((prev) => [...prev, s]);
    activeIdRef.current = s.id;
    setActiveId(s.id);
    setShowSessions(false);
    setInput("");
    clearAttachments();
    setEditing(null);
    setTimeout(() => textareaRef.current?.focus(), 60);
  }

  function switchSession(id: string) {
    pinnedRef.current = true;
    setShowJump(false);
    activeIdRef.current = id;
    setActiveId(id);
    setShowSessions(false);
    setEditing(null);
  }

  function deleteSession(id: string, e: React.MouseEvent) {
    e.stopPropagation();
    pinnedRef.current = true;
    setShowJump(false);
    updateQueue(id, []);
    updateSessions((prev) => {
      const next = prev.filter((s) => s.id !== id);
      if (activeId === id) {
        const newActive = next[next.length - 1]?.id ?? null;
        activeIdRef.current = newActive;
        setActiveId(newActive);
      }
      return next;
    });
  }

  // Build a brief page-context prefix for the first message in a new chat.
  function buildPageContext(): string {
    const path = pathname;
    if (path.includes("/explore") || path.includes("/graph")) return "[User is on the Graph Explorer tab] ";
    const finding = path.match(/^\/investigate\/findings\/([^/]+)\/?$/);
    if (finding) {
      try { return `[User is viewing finding: ${decodeURIComponent(finding[1])}] `; } catch { return "[User is on the Findings/Signals tab] "; }
    }
    if (path.includes("/findings")) return "[User is on the Findings/Signals tab] ";
    if (path.includes("/assets"))   {
      const match = path.match(/\/assets\/(.+)/);
      return match ? `[User is viewing asset: ${match[1]}] ` : "[User is on the Assets tab] ";
    }
    if (path.includes("/identity")) return "[User is on the Identity tab] ";
    if (path.includes("/dspm"))     return "[User is on the DSPM/Data tab] ";
    if (path.includes("/domains"))  return "[User is on the Domains/Attack Surface tab] ";
    if (path.startsWith("/decisions")) return "[User is on the Decisions tab] ";
    if (path.startsWith("/compliance")) return "[User is on the Compliance tab] ";
    if (path.startsWith("/investigate/drift")) return "[User is on the Drift tab] ";
    if (path.startsWith("/investigate/cost")) return "[User is on the Cost tab] ";
    if (path.startsWith("/settings")) return "[User is on the Settings tab] ";
    return "";
  }

  function updateQueue(id: string, queue: QueuedMessage[]) {
    queuesRef.current = { ...queuesRef.current, [id]: queue };
    setQueues(queuesRef.current);
  }

  function clearAttachments() {
    composerVersionRef.current++;
    attachmentsRef.current = [];
    setAttachments([]);
    setAttachmentErrors([]);
  }

  function addFiles(files: File[]) {
    if (!files.length) return;
    const version = composerVersionRef.current;
    pendingReadsRef.current++;
    setReadingFiles(true);
    attachmentReadRef.current = attachmentReadRef.current.then(async () => {
      const result = await readAttachments(files, attachmentsRef.current);
      if (version !== composerVersionRef.current) return;
      attachmentsRef.current = result.attachments;
      setAttachments(result.attachments);
      setAttachmentErrors((prev) => [...prev, ...result.errors]);
    }).finally(() => { pendingReadsRef.current--; if (!pendingReadsRef.current) setReadingFiles(false); });
  }

  const send = useCallback(async (text: string, retryId?: string, files: ChatAttachment[] = [], targetId?: string, editId?: string) => {
    const trimmed = text.trim();
    if (!retryId && new TextEncoder().encode(withAttachments(trimmed, files)).length > 190_000) {
      setAttachmentErrors(["Message and attachments exceed the 190,000 byte limit."]);
      return;
    }
    if ((!trimmed && !files.length && !retryId) || (busyRef.current && retryId)) return;

    // Get or create an active session using the ref (avoids stale closure)
    let currentSessions = sessionsRef.current;
    let currentActiveId = targetId ?? activeIdRef.current ?? activeId;

    if (busyRef.current && currentActiveId) {
      updateQueue(currentActiveId, [...(queuesRef.current[currentActiveId] ?? []), { id: uid(), text: trimmed, attachments: files, editId }]);
      return;
    }

    if (!currentActiveId || !currentSessions.find((s) => s.id === currentActiveId)) {
      const s = newSession();
      currentSessions = [...currentSessions, s];
      currentActiveId = s.id;
      updateSessions(currentSessions);
      activeIdRef.current = currentActiveId;
      setActiveId(currentActiveId);
    }

    const sid = currentActiveId;
    const session = currentSessions.find((s) => s.id === sid)!;

    // Bind the session to a subject the first time it's used: an explicit context
    // from graph:chat-open (a finding/asset) wins; otherwise the coarse route hint.
    // Sent as the request `context` on EVERY turn (below) so follow-ups keep it,
    // instead of being baked into just the first message.
    const sessionContext = session.context ?? (pendingCtxRef.current || (!session.general ? buildPageContext() : "") || undefined);
    pendingCtxRef.current = null;

    const retryIndex = retryId ? session.messages.findIndex((m) => m.id === retryId && m.role === "assistant") : -1;
    if (retryId && (retryIndex < 1 || session.messages[retryIndex - 1]?.role !== "user")) return;
    const editIndex = editId ? session.messages.findIndex((m) => m.id === editId && m.role === "user") : -1;
    if (editId && editIndex < 0) return;
    const baseMessages = retryId ? session.messages.slice(0, retryIndex) : editId ? session.messages.slice(0, editIndex) : session.messages;
    const userMsg: Message = retryId ? baseMessages[baseMessages.length - 1] : { id: uid(), role: "user", content: trimmed, attachments: files };
    const assistantId = uid();
    const assistantMsg: Message = { id: assistantId, role: "assistant", content: "", streaming: true };

    // Title = first user message (truncated)
    const title = baseMessages.length === 0 ? (trimmed || files[0]?.name || "New chat").slice(0, 50) : session.title;

    updateSessions((prev) => prev.map((s) =>
      s.id === sid
        ? { ...s, title, updatedAt: Date.now(), context: s.context ?? sessionContext, messages: retryId ? [...s.messages.slice(0, retryIndex), assistantMsg, ...s.messages.slice(retryIndex + 1)] : [...baseMessages, userMsg, assistantMsg] }
        : s
    ));
    if (!retryId) {
      pinnedRef.current = true;
      setShowJump(false);
    }
    if (!queuesRef.current[sid]?.length) pausedRef.current[sid] = false;
    setDrainId(null);
    busyRef.current = true;
    setStreaming(true);
    if (!open) setUnread((n) => n + 1);

    const ctrl = new AbortController();
    abortRef.current = ctrl;

    // History stays clean (no context baked into message content); the page/finding
    // context rides as a separate `context` field so it applies to every turn.
    const history = toHistory(retryId ? baseMessages : [...baseMessages, userMsg]);

    // Applies fn to this turn's assistant message; returning null removes it.
    const updateAssistant = (fn: (m: Message) => Message | null) => {
      updateSessions((prev) => prev.map((s) =>
        s.id === sid
          ? {
              ...s,
              messages: s.messages.flatMap((m) => {
                if (m.id !== assistantId) return [m];
                const next = fn(m);
                return next ? [next] : [];
              }),
            }
          : s
      ));
    };

    const drafts: Disposition[] = [];
    try {
      const stream = await streamPost(
        "/api/chat",
        { messages: history, context: sessionContext },
        { signal: ctrl.signal },
      );

      // Resolves only on the server's done event; an error event or a stream
      // that just stops rejects, so a failure never reads as a finished reply.
      await readEventStream(stream, (delta) => {
        updateAssistant((m) => ({ ...m, content: m.content + delta }));
      }, (name, data) => {
        if ((name === "tool_start" || name === "tool_done") && data && typeof data === "object") {
          const step = data as Record<string, unknown>;
          if (typeof step.id === "string" && typeof step.name === "string" && (name !== "tool_done" || typeof step.ok === "boolean")) {
            const clean: ChatToolStep = { id: step.id, name: step.name,
              ...(typeof step.target === "string" ? { target: step.target } : {}),
              ...(typeof step.ok === "boolean" ? { ok: step.ok } : {}),
              ...(typeof step.duration_ms === "number" ? { duration_ms: step.duration_ms } : {}),
              ...(typeof step.summary === "string" ? { summary: step.summary } : {}) };
            updateAssistant((m) => ({ ...m, tools: [...(m.tools ?? []).filter((t) => t.id !== clean.id), { ...m.tools?.find((t) => t.id === clean.id), ...clean }] }));
          }
        }
        if (name === "disposition" && isDisposition(data)) drafts.push(data);
        if (name === "action" && isAction(data)) {
          updateAssistant((m) => ({ ...m, actions: [...(m.actions ?? []), data] }));
        }
      });
    } catch (err: unknown) {
      if (ctrl.signal.aborted || (err as { name?: string }).name === "AbortError") {
        // Keep partial text; a retry stopped before text remains retryable.
        updateAssistant((m) => (m.content.trim() ? { ...m, streaming: false } : retryId ? { ...m, error: "Stopped", streaming: false } : null));
        pausedRef.current[sid] = true;
        busyRef.current = false;
        setStreaming(false);
        return;
      }
      const errText = err instanceof Error && err.message ? err.message : "Connection failed";
      updateAssistant((m) => ({ ...m, error: errText, streaming: false }));
      pausedRef.current[sid] = true;
      busyRef.current = false;
      setStreaming(false);
      return;
    }

    if (ctrl.signal.aborted) {
      updateAssistant((m) => m.content.trim() ? { ...m, streaming: false } : null);
      pausedRef.current[sid] = true;
      busyRef.current = false;
      setStreaming(false);
      return;
    }
    updateAssistant((m) => ({ ...m, streaming: false, dispositions: drafts }));
    busyRef.current = false;
    setStreaming(false);
    setDrainId(sid);
  }, [open, activeId, pathname]);

  // Keep sendRef current so the chat-open/auto-send paths (which run from event
  // handlers and effects with stale closures) always call the latest send.
  useEffect(() => { sendRef.current = (text) => { void send(text); }; }, [send]);

  useEffect(() => {
    if (!drainId || streaming) return;
    setDrainId(null);
    const eligible = (id: string | null) => !!id && !pausedRef.current[id] && (queuesRef.current[id]?.length ?? 0) > 0;
    const nextId = eligible(drainId) ? drainId : eligible(activeIdRef.current) ? activeIdRef.current : Object.keys(queuesRef.current).find(eligible);
    if (!nextId) return;
    const queue = queuesRef.current[nextId] ?? [];
    if (!queue.length || !sessionsRef.current.some((s) => s.id === nextId)) return;
    updateQueue(nextId, queue.slice(1));
    void send(queue[0].text, undefined, queue[0].attachments, nextId, queue[0].editId);
  }, [drainId, streaming, send]);

  function stopStreaming() {
    abortRef.current?.abort();
  }

  function submit() {
    if (readingFiles || (!input.trim() && !attachments.length)) return;
    if (new TextEncoder().encode(withAttachments(input.trim(), attachments)).length > 190_000) {
      setAttachmentErrors(["Message and attachments exceed the 190,000 byte limit."]);
      return;
    }
    if (attachments.some((a) => a.content === undefined)) {
      setAttachmentErrors(["Attachment content is unavailable after reload. Remove or attach the file again."]);
      return;
    }
    void send(input, undefined, attachments, undefined, editing?.sessionId === activeId ? editing.messageId : undefined);
    setInput("");
    clearAttachments();
    setEditing(null);
  }

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [input, open, widthMode, customWidth]);

  function handleKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  }

  const hasMessages = messages.length > 0;
  const queued = activeId ? queues[activeId] ?? [] : [];
  const sortedSessions = [...sessions].sort((a, b) => b.updatedAt - a.updatedAt);

  function openAction(action: ChatAction) {
    if (action.kind === "graph_query") {
      if (pathname === "/investigate/graph" && search.q === action.query && String(search.autorun) === "1") {
        window.dispatchEvent(new CustomEvent("graph:run-cypher", { detail: { cypher: action.query } }));
        return;
      }
      void navigate({ to: "/investigate/graph", search: { q: action.query!, autorun: "1" } });
    } else if (action.kind === "findings_filter") {
      void navigate({ to: "/investigate/findings", search: action.params ?? {} });
    } else if (action.kind === "compliance") {
      void navigate({ to: "/compliance" });
    } else if (action.kind === "review_queue") {
      void navigate({ to: "/decisions" });
    } else if (action.kind === "drift") {
      void navigate({ to: "/investigate/drift" });
    } else {
      const asset = action.kind === "asset";
      const prefix = asset ? "/investigate/assets/" : "/investigate/findings/";
      const [encoded, hash] = action.path.slice(prefix.length).split("#");
      try {
        const id = decodeURIComponent(encoded);
        if (asset) void navigate({ to: "/investigate/assets/$id", params: { id }, hash: hash || undefined });
        else void navigate({ to: "/investigate/findings/$id", params: { id } });
      } catch { /* Ignore malformed persisted actions. */ }
    }
  }

  return (
    <>
      <style>{`
        @keyframes chat-cursor-blink { 0%,100%{opacity:1} 50%{opacity:0} }
        @keyframes ping { 75%,100%{transform:scale(2);opacity:0} }
        .chat-queue button, .chat-attachment button { border: 0; border-radius: 5px; padding: 3px 6px; background: transparent; color: var(--graph-teal); cursor: pointer; font-size: 11px; }
        .chat-queue button:hover, .chat-attachment button:hover { background: var(--graph-teal-tint); }
        .chat-queue button:disabled, .chat-attachment button:disabled { opacity: .45; cursor: not-allowed; }
        @media(prefers-reduced-motion:reduce){.chat-inner{animation:none!important}}
      `}</style>

      {/* ── FAB trigger ── */}
      <button
        ref={fabRef}
        aria-label={open ? "Close AI assistant" : "Open AI assistant"}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        style={{
          position: "fixed", bottom: "24px", right: "24px", zIndex: 30,
          width: "48px", height: "48px", borderRadius: "50%",
          background: "linear-gradient(135deg,var(--graph-teal-solid-a),var(--graph-teal-solid-b))",
          border: "1px solid var(--graph-teal-line)",
          boxShadow: "0 0 20px var(--graph-teal-line),var(--graph-shadow-pop)",
          display: "flex", alignItems: "center", justifyContent: "center",
          cursor: "pointer", color: "#ffffff",
          transition: "box-shadow 0.2s,transform 0.15s",
        }}
        onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.transform = "scale(1.07)"; }}
        onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.transform = "scale(1)"; }}
      >
        {open ? <X style={{ width: "20px", height: "20px" }} /> : <MsgIcon className="h-5 w-5" />}
        {!open && unread > 0 && (
          <span style={{
            position: "absolute", top: "-4px", right: "-4px",
            minWidth: "18px", height: "18px", padding: "0 4px", borderRadius: "9px",
            background: "#dc2626", color: "#fff", fontSize: "11px", fontWeight: 600,
            display: "flex", alignItems: "center", justifyContent: "center",
          }}>
            {unread > 9 ? "9+" : unread}
          </span>
        )}
      </button>

      {/* ── Panel ── */}
      {open && (
        <div
          ref={panelRef}
          className="chat-inner vg-overlay-text"
          role="dialog"
          aria-label="Ask Vulngraph AI"
          onDragEnter={(e) => { if (Array.from(e.dataTransfer.types).includes("Files")) { e.preventDefault(); dragDepthRef.current++; setDragging(true); } }}
          onDragOver={(e) => { if (Array.from(e.dataTransfer.types).includes("Files")) e.preventDefault(); }}
          onDragLeave={(e) => { e.preventDefault(); dragDepthRef.current = Math.max(0, dragDepthRef.current - 1); if (!dragDepthRef.current) setDragging(false); }}
          onDrop={(e) => { e.preventDefault(); dragDepthRef.current = 0; setDragging(false); addFiles(Array.from(e.dataTransfer.files)); }}
          style={{
            position: "fixed", top: 0, right: 0, bottom: 0, width: customWidth !== null ? `min(${customWidth}px, 85vw)` : widthMode === "expanded" ? "62vw" : `min(${widthMode === "wide" ? 760 : 460}px, 100vw)`,
            zIndex: 39, display: "flex", flexDirection: "column",
            background: "var(--graph-panel-bg)",
            borderLeft: "1px solid var(--graph-panel-border)",
            boxShadow: "var(--graph-shadow-drawer)",
            animation: "slide-over-in 0.22s cubic-bezier(0.22,1,0.36,1) both",
          }}
        >
          {dragging && <div style={{ position: "absolute", inset: 0, zIndex: 4, display: "grid", placeItems: "center", pointerEvents: "none", background: "var(--graph-panel-bg)", opacity: 0.94, border: "2px dashed var(--graph-teal)", color: "var(--graph-teal)", fontWeight: 600 }}>Drop text files to attach</div>}
          <div role="separator" aria-label="Resize chat" onPointerDown={(e) => {
            e.preventDefault();
            const move = (ev: PointerEvent) => setCustomWidth(Math.max(Math.min(400, window.innerWidth * .85), Math.min(window.innerWidth * .85, window.innerWidth - ev.clientX)));
            stopResizeRef.current?.();
            const handle = e.currentTarget;
            const pointerId = e.pointerId;
            handle.setPointerCapture?.(pointerId);
            const up = () => { if (handle.hasPointerCapture?.(pointerId)) handle.releasePointerCapture?.(pointerId); window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", up); stopResizeRef.current = null; };
            stopResizeRef.current = up;
            window.addEventListener("pointermove", move); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", up);
          }} style={{ position: "absolute", left: -5, top: 0, bottom: 0, width: 10, cursor: "col-resize", touchAction: "none" }} />
          {/* ── Header ── */}
          <div style={{
            display: "flex", alignItems: "center", justifyContent: "space-between",
            padding: "13px 14px", borderBottom: "1px solid var(--graph-border)",
            flexShrink: 0,
          }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              {/* live pulse */}
              <span style={{ position: "relative", display: "inline-flex", width: "8px", height: "8px" }}>
                <span style={{
                  position: "absolute", inset: 0, borderRadius: "50%",
                  background: "var(--graph-teal)", opacity: 0.4,
                  animation: "ping 2s cubic-bezier(0,0,0.2,1) infinite",
                }} />
                <span style={{ position: "relative", width: "8px", height: "8px", borderRadius: "50%", background: "var(--graph-teal)" }} />
              </span>
              <span style={{
                fontFamily: "var(--font-display)", fontSize: "13px", fontWeight: 600,
                letterSpacing: "-0.015em", color: "var(--graph-text)",
              }}>
                Vulngraph AI
              </span>
              {/* Session switcher button */}
              {sessions.length > 0 && (
                <button
                  onClick={() => setShowSessions((v) => !v)}
                  title="Conversation history"
                  style={{
                    fontSize: "11px", color: showSessions ? "var(--graph-teal)" : "var(--graph-text-3)",
                    background: showSessions ? "var(--graph-teal-tint)" : "transparent",
                    border: "1px solid " + (showSessions ? "var(--graph-teal-line)" : "var(--graph-border)"),
                    borderRadius: "5px", padding: "2px 7px", cursor: "pointer",
                    transition: "all 0.15s",
                  }}
                >
                  {sessions.length} {sessions.length === 1 ? "chat" : "chats"}
                </button>
              )}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
              <button aria-label="Cycle chat width" title="Cycle chat width" onClick={() => { setCustomWidth(null); setWidthMode((v) => v === "normal" ? "wide" : v === "wide" ? "expanded" : "normal"); }} style={{ border: "1px solid var(--graph-border)", background: "transparent", color: "var(--graph-text-3)", borderRadius: 6, padding: "4px 7px", cursor: "pointer" }}>{customWidth !== null ? "Custom" : widthMode === "normal" ? "Normal" : widthMode === "wide" ? "Wide" : "Expanded"}</button>
              {/* New chat */}
              <button
                onClick={() => startNewSession()}
                title="New chat"
                style={{
                  display: "flex", alignItems: "center", justifyContent: "center",
                  width: "28px", height: "28px", borderRadius: "6px",
                  border: "1px solid var(--graph-border)", background: "transparent",
                  color: "var(--graph-text-3)", cursor: "pointer", transition: "all 0.15s",
                }}
                onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-teal-tint)"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-teal)"; (e.currentTarget as HTMLButtonElement).style.borderColor = "var(--graph-teal-line)"; }}
                onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "transparent"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text-3)"; (e.currentTarget as HTMLButtonElement).style.borderColor = "var(--graph-border)"; }}
              >
                <Plus style={{ width: "14px", height: "14px" }} />
              </button>
              {/* Close */}
              <button
                onClick={() => setOpen(false)}
                aria-label="Close"
                style={{
                  display: "flex", alignItems: "center", justifyContent: "center",
                  width: "28px", height: "28px", borderRadius: "6px",
                  border: "1px solid var(--graph-border)", background: "transparent",
                  color: "var(--graph-text-3)", cursor: "pointer", transition: "all 0.15s",
                }}
                onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-surface-3)"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text)"; }}
                onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "transparent"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text-3)"; }}
              >
                <X style={{ width: "14px", height: "14px" }} />
              </button>
            </div>
          </div>

          {activeSession?.context && <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 14px", borderBottom: "1px solid var(--graph-border)", fontSize: 11 }}>
            <span title={activeSession.context} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "var(--graph-text-3)", flex: 1 }}>Context: {activeSession.context.replace(/^\[|\]\s*$/g, "")}</span>
            <button onClick={() => startNewSession(true)} style={{ color: "var(--graph-teal)", background: "transparent", border: 0, cursor: "pointer", whiteSpace: "nowrap" }}>New general chat</button>
          </div>}
          {/* ── Session list (slide-down) ── */}
          {showSessions && (
            <div style={{
              borderBottom: "1px solid var(--graph-border)",
              background: "var(--graph-surface)", flexShrink: 0,
              maxHeight: "220px", overflowY: "auto",
            }}>
              {sortedSessions.map((s) => (
                <div
                  key={s.id}
                  onClick={() => switchSession(s.id)}
                  style={{
                    display: "flex", alignItems: "center", justifyContent: "space-between",
                    padding: "8px 14px", cursor: "pointer",
                    background: s.id === activeId ? "var(--graph-teal-tint)" : "transparent",
                    borderLeft: s.id === activeId ? "2px solid var(--graph-teal)" : "2px solid transparent",
                    transition: "background 0.15s",
                  }}
                  onMouseEnter={(e) => { if (s.id !== activeId) (e.currentTarget as HTMLDivElement).style.background = "var(--graph-surface)"; }}
                  onMouseLeave={(e) => { if (s.id !== activeId) (e.currentTarget as HTMLDivElement).style.background = "transparent"; }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{
                      fontSize: "12px", fontWeight: s.id === activeId ? 500 : 400,
                      color: s.id === activeId ? "var(--graph-text)" : "var(--graph-text-2)",
                      overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                      maxWidth: "340px",
                    }}>
                      {s.title || "New chat"}
                    </div>
                    <div style={{ fontSize: "11px", color: "var(--graph-text-3)", marginTop: "1px" }}>
                      {s.messages.filter((m) => m.role === "user").length} messages ·{" "}
                      {new Date(s.updatedAt).toLocaleDateString()}
                    </div>
                  </div>
                  <button
                    onClick={(e) => deleteSession(s.id, e)}
                    title="Delete"
                    style={{
                      flexShrink: 0, display: "flex", alignItems: "center", justifyContent: "center",
                      width: "22px", height: "22px", borderRadius: "4px",
                      border: "none", background: "transparent", color: "var(--graph-text-3)",
                      cursor: "pointer", opacity: 0, transition: "opacity 0.15s",
                    }}
                    onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.opacity = "1"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-red)"; }}
                    onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.opacity = "0"; }}
                  >
                    <X style={{ width: "11px", height: "11px" }} />
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* ── Messages ── */}
          <div aria-label="Chat messages" onScroll={(e) => {
            const el = e.currentTarget;
            pinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
            setShowJump(!pinnedRef.current);
          }} style={{
            flex: 1, overflowY: "auto", padding: "16px",
            display: "flex", flexDirection: "column", gap: "14px",
          }}>
            {!hasMessages && (
              <div style={{
                display: "flex", flexDirection: "column", alignItems: "center",
                gap: "20px", marginTop: "32px", textAlign: "center",
              }}>
                <svg width="48" height="48" viewBox="0 0 48 48" fill="none" aria-hidden="true" style={{ opacity: 0.3 }}>
                  <circle cx="24" cy="12" r="5" stroke="var(--graph-teal)" strokeWidth="1.5" />
                  <circle cx="10" cy="36" r="5" stroke="var(--graph-text-3)" strokeWidth="1.5" />
                  <circle cx="38" cy="36" r="5" stroke="var(--graph-text-3)" strokeWidth="1.5" />
                  <line x1="24" y1="17" x2="10" y2="31" stroke="var(--graph-border-2)" strokeWidth="1" strokeDasharray="3 2" />
                  <line x1="24" y1="17" x2="38" y2="31" stroke="var(--graph-border-2)" strokeWidth="1" strokeDasharray="3 2" />
                </svg>
                <div>
                  <p style={{ fontSize: "13px", fontWeight: 500, color: "var(--graph-text-2)", marginBottom: "6px", fontFamily: "var(--font-display)" }}>
                    Ask anything about your security posture.
                  </p>
                  <p style={{ fontSize: "11px", color: "var(--graph-text-3)", lineHeight: 1.6 }}>
                    Queries your live asset graph, findings, and cloud APIs.
                  </p>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px", width: "100%" }}>
                  {suggestions(pathname).map((q) => (
                    <button
                      key={q}
                      onClick={() => void send(q)}
                      disabled={streaming}
                      style={{
                        padding: "8px 12px", borderRadius: "8px",
                        border: "1px solid var(--graph-border-2)",
                        background: "var(--graph-surface)",
                        color: "var(--graph-text-2)", fontSize: "11px",
                        textAlign: "left", cursor: "pointer", lineHeight: 1.45,
                        transition: "all 0.15s",
                      }}
                      onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-teal-tint)"; (e.currentTarget as HTMLButtonElement).style.borderColor = "var(--graph-teal-line)"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text)"; }}
                      onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-surface)"; (e.currentTarget as HTMLButtonElement).style.borderColor = "var(--graph-border-2)"; (e.currentTarget as HTMLButtonElement).style.color = "var(--graph-text-2)"; }}
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map((msg, index) => {
              const isUser = msg.role === "user";
              const doneTools = msg.tools?.filter((t) => t.ok !== undefined) ?? [];
              return (
                <div key={msg.id} style={{ display: "flex", flexDirection: "column", alignItems: isUser ? "flex-end" : "flex-start", gap: "4px" }}>
                  <div style={{
                    maxWidth: "92%",
                    padding: isUser ? "8px 12px" : "10px 13px",
                    borderRadius: isUser ? "12px 12px 3px 12px" : "3px 12px 12px 12px",
                    background: isUser ? "var(--graph-surface-4)" : "var(--graph-surface-2)",
                    border: isUser ? "1px solid var(--graph-border-2)" : "1px solid var(--graph-border)",
                    fontSize: "13px", lineHeight: 1.6,
                    color: isUser ? "var(--graph-text)" : "var(--graph-text-2)",
                    wordBreak: "break-word",
                  }}>
                    {isUser ? (
                      <><span style={{ whiteSpace: "pre-wrap" }}>{msg.content}</span>{msg.attachments?.map((a, i) => <div key={`${a.name}-${i}`} style={{ fontSize: 11, color: "var(--graph-text-3)" }}>📎 {a.name} · {attachmentSize(a.size)}{a.content === undefined && " · content unavailable"}</div>)}</>
                    ) : msg.streaming && msg.content.length === 0 ? (
                      <span style={{ display: "flex", gap: "3px", alignItems: "center", height: "16px" }}>
                        {[0,1,2].map((i) => (
                          <span key={i} style={{
                            width: "4px", height: "4px", borderRadius: "50%",
                            background: "var(--graph-teal)", opacity: 0.6,
                            animation: `chat-cursor-blink 1.2s ease-in-out ${i * 0.2}s infinite`,
                          }} />
                        ))}
                      </span>
                    ) : (
                      <>
                        {msg.content && renderMarkdown(msg.content, { allowRunCypher: false })}
                        {msg.streaming && <Cursor />}
                        {msg.error && (
                          <div role="alert" style={{ color: "var(--graph-red)", marginTop: msg.content ? "6px" : 0 }}>
                            ⚠ {msg.error}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                  {isUser && <button disabled={streaming || readingFiles || !!input || attachments.length > 0} title="Clear the composer before editing" onClick={() => { setAttachmentErrors([]); setInput(msg.content); composerVersionRef.current++; attachmentsRef.current = msg.attachments ?? []; setAttachments(attachmentsRef.current); setEditing({ sessionId: activeId!, messageId: msg.id }); textareaRef.current?.focus(); }} style={{ color: "var(--graph-text-3)", background: "transparent", border: 0, cursor: "pointer", fontSize: 11 }}>Edit</button>}
                  {!isUser && msg.tools && msg.tools.length > 0 && <div style={{ width: "100%", fontSize: 11, color: "var(--graph-text-3)" }}>
                    {msg.streaming && msg.tools.filter((t) => t.ok === undefined).map((t) => <div key={t.id} style={{ color: "var(--graph-teal)" }}><span style={{ animation: "chat-cursor-blink 1.2s ease-in-out infinite" }}>●</span> Checking <code>{t.name}</code>…{t.target && ` ${t.target}`}</div>)}
                    {doneTools.length > 0 && <details><summary style={{ cursor: "pointer" }}>Checked {doneTools.length} {doneTools.length === 1 ? "source" : "sources"}</summary>
                      {doneTools.map((t) => <div key={t.id} style={{ padding: "3px 0" }}><span aria-label={t.ok ? "Succeeded" : "Failed"} style={{ color: t.ok ? "var(--graph-teal)" : "var(--graph-red)" }}>●</span> {t.name.replace(/_/g, " ")}{t.target && ` · ${t.target}`}{t.duration_ms !== undefined && ` · ${t.duration_ms}ms`}{t.summary && <div>{t.summary}</div>}</div>)}
                    </details>}
                  </div>}
                  {!isUser && msg.error && messages[index - 1]?.role === "user" && <button disabled={streaming} onClick={() => void send(messages[index - 1].content, msg.id)} style={{ color: "var(--graph-teal)", background: "transparent", border: "1px solid var(--graph-border)", borderRadius: 6, padding: "3px 8px", cursor: "pointer" }}>Retry</button>}
                  {!isUser && msg.actions && msg.actions.filter(isAction).map((action, i) => (
                    <div key={`${action.kind}-${action.path}-${i}`} style={{ display: "flex", alignItems: "center", gap: "4px" }}>
                      <button onClick={() => openAction(action)} style={{ display: "flex", alignItems: "center", gap: "5px", border: "1px solid var(--graph-teal-line)", borderRadius: "6px", background: "var(--graph-teal-tint)", color: "var(--graph-teal)", padding: "4px 8px", fontSize: "11px", cursor: "pointer" }}>
                        {action.kind === "graph_query" && <Network size={12} />}{action.label} ↗
                      </button>
                      {action.kind === "graph_query" && action.query && <CopyButton text={action.query} title="Copy Cypher" />}
                    </div>
                  ))}
                  {!isUser && !msg.error && !msg.streaming && msg.dispositions?.map((draft, i) => isDisposition(draft) ? <DispositionCard key={i} draft={draft} onApplied={(reason, days) => updateSessions((prev) => prev.map((s) => s.id !== activeId ? s : { ...s, messages: s.messages.map((m) => m.id !== msg.id ? m : { ...m, dispositions: m.dispositions?.map((d, j) => j === i ? { ...d, reason, days, applied: true } : d) }) }))} /> : null)}
                  {/* Copy button on completed assistant messages */}
                  {!isUser && !msg.streaming && !msg.error && msg.content && (
                    <CopyButton text={msg.content} />
                  )}
                  {!isUser && index === messages.length - 1 && !msg.streaming && !msg.error && messages[index - 1]?.role === "user" && <button disabled={streaming} onClick={() => void send("", msg.id)} style={{ color: "var(--graph-text-3)", background: "transparent", border: 0, cursor: "pointer", fontSize: 11 }}>Regenerate</button>}
                </div>
              );
            })}
            <div ref={bottomRef} />
          </div>

          {showJump && <button onClick={() => { pinnedRef.current = true; setShowJump(false); bottomRef.current?.scrollIntoView?.({ behavior: "smooth" }); }} style={{ alignSelf: "center", margin: "-32px 0 6px", zIndex: 1, border: "1px solid var(--graph-border)", borderRadius: 16, padding: "4px 10px", background: "var(--graph-panel-bg)", color: "var(--graph-text)", cursor: "pointer", fontSize: 11 }}>Jump to bottom ↓</button>}
          {/* ── Input ── */}
          <div style={{
            padding: "11px 13px 13px",
            borderTop: "1px solid var(--graph-border)",
            flexShrink: 0,
          }}>
            {queued.length > 0 && <div className="chat-queue" aria-label="Queued messages" style={{ marginBottom: 10, padding: 10, border: "1px solid var(--graph-border)", borderRadius: 8, background: "var(--graph-surface-2)", fontSize: 12, maxHeight: 180, overflowY: "auto" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}><strong style={{ flex: 1 }}>Queued ({queued.length})</strong>
                {!streaming && <button onClick={() => { if (!activeId) return; const [next, ...rest] = queuesRef.current[activeId] ?? []; if (!next) return; pausedRef.current[activeId] = false; updateQueue(activeId, rest); void send(next.text, undefined, next.attachments, activeId, next.editId); }}>Send next</button>}
                <button onClick={() => { if (activeId) updateQueue(activeId, []); }}>Clear</button>
              </div>
              {queued.map((item) => <div key={item.id} style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
                <div style={{ flex: 1, minWidth: 0 }}><div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{item.editId ? "Edit: " : ""}{item.text}</div>{item.attachments.map((a, i) => <div key={`${a.name}-${i}`} style={{ color: "var(--graph-text-3)", fontSize: 11, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>📎 {a.name} · {attachmentSize(a.size)}</div>)}</div>
                <button aria-label="Edit queued message" disabled={readingFiles || !!input || attachments.length > 0} title="Clear the composer before editing" onClick={() => { if (!activeId) return; setAttachmentErrors([]); setInput(item.text); composerVersionRef.current++; attachmentsRef.current = item.attachments; setAttachments(item.attachments); setEditing(item.editId ? { sessionId: activeId, messageId: item.editId } : null); updateQueue(activeId, queued.filter((q) => q.id !== item.id)); textareaRef.current?.focus(); }}>Edit</button>
                <button aria-label="Remove queued message" onClick={() => { if (activeId) updateQueue(activeId, queued.filter((q) => q.id !== item.id)); }}>×</button>
              </div>)}
            </div>}
            {editing && <div style={{ fontSize: 11, marginBottom: 6, color: "var(--graph-text-3)" }}>Editing message · subsequent turns will be removed <button onClick={() => setEditing(null)}>Cancel</button></div>}
            {attachments.length > 0 && <div className="chat-attachment" style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>{attachments.map((a, i) => <span key={`${a.name}-${i}`} style={{ padding: "3px 7px", border: "1px solid var(--graph-border)", borderRadius: 8, fontSize: 11, overflowWrap: "anywhere" }}>📎 {a.name} · {attachmentSize(a.size)}{a.content === undefined && " · content unavailable"} <button disabled={readingFiles} aria-label={`Remove ${a.name}`} onClick={() => { const next = attachmentsRef.current.filter((_, n) => n !== i); attachmentsRef.current = next; setAttachments(next); }}>×</button></span>)}</div>}
            {attachmentErrors.map((error, i) => <div role="alert" key={`${error}-${i}`} style={{ color: "var(--graph-red)", fontSize: 11, marginBottom: 6 }}>{error} <button aria-label="Dismiss attachment error" onClick={() => setAttachmentErrors((prev) => prev.filter((_, n) => n !== i))}>×</button></div>)}
            <div style={{ display: "flex", gap: "8px", alignItems: "flex-end" }}>
              <input ref={fileInputRef} aria-label="Choose attachments" type="file" multiple hidden onChange={(e) => { addFiles(Array.from(e.target.files ?? [])); e.target.value = ""; }} />
              <button aria-label="Attach file" title="Attach file" onClick={() => fileInputRef.current?.click()} style={{ height: 36, border: "1px solid var(--graph-border)", borderRadius: 8, background: "transparent", color: "var(--graph-text-3)", cursor: "pointer" }}><Paperclip size={16} /></button>
              <textarea
                ref={textareaRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                onPaste={(e) => { if (e.clipboardData.files.length) { e.preventDefault(); addFiles(Array.from(e.clipboardData.files)); } }}
                placeholder="Ask about your security posture…"
                rows={1}
                style={{
                  flex: 1, resize: "none", padding: "8px 10px", borderRadius: "8px",
                  border: "1px solid var(--graph-border-2)",
                  background: "var(--graph-input-bg)", color: "var(--graph-text)",
                  fontSize: "13px", lineHeight: 1.5, fontFamily: "var(--font-body)",
                  outline: "none", transition: "border-color 0.15s, height 0.12s ease",
                  maxHeight: "160px", overflowY: "auto", minHeight: "36px",
                }}
                onFocus={(e) => { e.currentTarget.style.borderColor = "var(--graph-teal-line)"; }}
                onBlur={(e)  => { e.currentTarget.style.borderColor = "var(--graph-border-2)"; }}
              />
              {streaming && (
                <button
                  onClick={stopStreaming}
                  title="Stop generating"
                  style={{
                    height: "36px", padding: "0 12px", borderRadius: "8px",
                    border: "1px solid var(--st-crit-bd)",
                    background: "var(--st-crit-bg)", color: "var(--st-crit-fg)",
                    fontSize: "12px", fontWeight: 600, cursor: "pointer",
                    display: "flex", alignItems: "center", gap: "5px",
                    flexShrink: 0, transition: "all 0.15s",
                  }}
                >
                  <Square style={{ width: "10px", height: "10px", fill: "var(--st-crit-fg)" }} />
                  Stop
                </button>
              )}
                <button
                  onClick={submit}
                  disabled={readingFiles || (!input.trim() && !attachments.length)}
                  style={{
                    height: "36px", padding: "0 14px", borderRadius: "8px",
                    border: "none",
                    background: !input.trim() && !attachments.length ? "var(--graph-surface-3)" : "linear-gradient(135deg,var(--graph-teal-solid-a),var(--graph-teal-solid-b))",
                    color: !input.trim() && !attachments.length ? "var(--graph-text-3)" : "#ffffff",
                    fontSize: "12px", fontWeight: 600,
                    cursor: !input.trim() && !attachments.length ? "not-allowed" : "pointer",
                    flexShrink: 0, fontFamily: "var(--font-body)", transition: "all 0.15s",
                  }}
                >
                  Ask
                </button>
            </div>
            <p style={{ fontSize: "11px", color: "var(--graph-text-3)", margin: "5px 0 0", lineHeight: 1.4 }}>
              Enter to send · Shift+Enter for newline
            </p>
          </div>
        </div>
      )}
    </>
  );
}
