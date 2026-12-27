import { useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowRight, Loader2, Sparkles, X } from "lucide-react";
import { APIError, type NLResult } from "../lib/api";
import { askGraph } from "../lib/queries";
import { NODE_LABELS } from "../lib/queryLibrary";
import { describeCypher, summarizeResult, unappliedParts, type QueryShape } from "../lib/nlAnswer";

// ── NLQBar — ask the graph in plain English ──────────────────────────────────
// Posts the question to POST /api/graph/nl, the one server-side NL→Cypher path
// (the server owns the schema prompt — the frontend must not carry a copy).
// The server runs the generated Cypher, so the result is handed straight to the
// page (onQuery) and answered here in words. The answer is built from the rows
// that came back and from the query text, never from the model's prose; the
// model's own reading of the question is shown beside it, labelled as such,
// with every part of the question the query did not apply.

interface Props {
  // onQuery receives the Cypher that ran, the question it answers, and the
  // already-computed result, so callers need not execute it again.
  onQuery: (cypher: string, label: string, result?: NLResult) => void;
  placeholder?: string;
  className?: string;
  // warningsShownByCaller: the caller renders the result's warnings beside
  // the result it adopts (the Explore page), so they are not shown twice.
  warningsShownByCaller?: boolean;
}

type Status = "idle" | "loading" | "done" | "error";

type Answered = { question: string; cypher: string; result: NLResult; shape: QueryShape };

// errorHint says what a person can do about a failed question.
export function errorHint(err: unknown): string {
  const status = err instanceof APIError ? err.status : 0;
  switch (status) {
    case 400:
      // A 400 is either the feature being off or the request itself.
      return /not configured/i.test((err as Error).message)
        ? "Ask AI needs an LLM provider; an admin can configure one (LLM_PROVIDER / LLM_API_KEY)."
        : "The question was refused as sent — type a question and ask again.";
    case 429:
      return "Too many questions in a short time — wait a moment and ask again.";
    case 503:
    case 504:
      return "This is not about your question — try again shortly, or ask an admin to check the AI provider and graph engine.";
    default:
      return `Try naming what you're after — the graph knows ${NODE_LABELS.join(", ")}.`;
  }
}

function shapeLine(shape: QueryShape): string {
  const parts: string[] = [];
  if (shape.patterns.length > 0) parts.push(shape.patterns.join("; "));
  if (shape.where) parts.push(`where ${shape.where}`);
  if (shape.orderBy) parts.push(`sorted by ${shape.orderBy}`);
  if (shape.limit !== undefined) parts.push(`at most ${shape.limit}`);
  return parts.join(" · ");
}

export function NLQBar({ onQuery, placeholder, className = "", warningsShownByCaller = false }: Props) {
  const [input, setInput] = useState("");
  const [status, setStatus] = useState<Status>("idle");
  const [answered, setAnswered] = useState<Answered | null>(null);
  const [error, setError] = useState<{ message: string; hint: string } | null>(null);
  const [asked, setAsked] = useState("");
  const abortRef = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const canAsk = input.trim() !== "" && status !== "loading";

  async function submit() {
    const question = input.trim();
    if (!question || status === "loading") return;

    setStatus("loading");
    setError(null);
    setAsked(question);

    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;

    try {
      const data = await askGraph(question, ctrl.signal);
      const cypher = (data.generated_cypher ?? "").trim();
      if (!cypher) throw new Error("The AI returned no query for this question.");
      const shape = describeCypher(cypher);
      setAnswered({ question, cypher, result: data, shape });
      setStatus("done");
      onQuery(cypher, question, data);
    } catch (err: unknown) {
      if ((err as Error).name === "AbortError") {
        setStatus(answered ? "done" : "idle");
        return;
      }
      setError({ message: (err as Error).message || "Ask AI failed for an unknown reason.", hint: errorHint(err) });
      setStatus("error");
    }
  }

  function stop() {
    abortRef.current?.abort();
  }

  function dismiss() {
    setStatus("idle");
    setAnswered(null);
    setError(null);
    inputRef.current?.focus();
  }

  const answer = useMemo(() => (answered ? summarizeResult(answered.result, answered.shape) : null), [answered]);
  const unapplied = useMemo(() => (answered ? unappliedParts(answered.result) : []), [answered]);

  return (
    <div className={`rounded-xl border border-border-subtle bg-surface ${className}`}>
      <form
        className="flex items-center gap-2 px-3 py-2"
        onSubmit={(e) => { e.preventDefault(); void submit(); }}
      >
        <Sparkles className="h-3.5 w-3.5 shrink-0 text-purple-400" aria-hidden />
        <input
          ref={inputRef}
          type="text"
          aria-label="Ask AI a question about the graph"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={placeholder ?? "Ask AI — e.g. 'show me Lambdas whose roles can escalate to another role'"}
          readOnly={status === "loading"}
          className="flex-1 bg-transparent text-[12px] text-text placeholder-text-3 focus:outline-none"
        />
        {status === "loading" ? (
          <span className="flex items-center gap-2 text-[11px] text-text-2" role="status">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-purple-400" aria-hidden />
            Asking…
            <button type="button" onClick={stop} className="text-text-3 underline hover:text-text-2">stop</button>
          </span>
        ) : (
          <button
            type="submit"
            disabled={!canAsk}
            title={canAsk ? "Ask AI (Enter)" : "Type a question first"}
            className={`flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium transition-colors ${
              canAsk
                ? "bg-purple-500 text-white hover:bg-purple-400"
                : "cursor-not-allowed border border-border-subtle text-text-3"
            }`}
          >
            Ask AI <ArrowRight className="h-3 w-3" aria-hidden />
          </button>
        )}
      </form>

      {status === "error" && error && (
        <div className="border-t border-border-subtle px-3 py-2" role="alert">
          <div className="flex items-start justify-between gap-2">
            <p className="text-[11px] text-red">
              <span className="font-medium">Ask AI failed:</span> {error.message}
            </p>
            <button onClick={dismiss} aria-label="Dismiss" className="shrink-0 text-text-3 hover:text-text-2"><X className="h-3.5 w-3.5" /></button>
          </div>
          <p className="mt-1 text-[11px] text-text-3">{error.hint}</p>
          <p className="mt-1 text-[11px] text-text-3">Question: “{asked}”</p>
        </div>
      )}

      {answered && answer && status !== "error" && (
        <div className="space-y-2 border-t border-border-subtle px-3 py-2 text-[12px]" aria-live="polite">
          <div className="flex items-start justify-between gap-2">
            <p className="text-[11px] text-text-3">
              You asked: <span className="text-text-2">“{answered.question}”</span>
            </p>
            <button onClick={dismiss} aria-label="Dismiss answer" className="shrink-0 text-text-3 hover:text-text-2"><X className="h-3.5 w-3.5" /></button>
          </div>

          <div>
            <p className="font-medium text-text">{answer.headline}</p>
            {answer.details.length > 0 && (
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-text-2">
                {answer.details.map((d, i) => <li key={i}>{d}</li>)}
              </ul>
            )}
            {answer.capNote && <p className="mt-1 text-[11px] text-amber">{answer.capNote}</p>}
          </div>

          <dl className="space-y-1 text-[11px]">
            {answered.result.interpretation && (
              <div>
                <dt className="inline text-text-3">Looking for (the AI's reading): </dt>
                <dd className="inline text-text-2">{answered.result.interpretation}</dd>
              </div>
            )}
            <div>
              <dt className="inline text-text-3">What the query checked: </dt>
              <dd className="inline text-text-2">{shapeLine(answered.shape) || "see the query below"}</dd>
            </div>
          </dl>

          {unapplied.length > 0 && (
            <div className="rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-[11px] text-amber">
              <p className="flex items-center gap-1 font-medium">
                <AlertTriangle className="h-3 w-3" aria-hidden /> Not applied — this answers a broader question than you asked
              </p>
              <ul className="mt-0.5 space-y-0.5">
                {unapplied.map((u, i) => (
                  <li key={i}>
                    “{u.term}”: {u.reason}{u.source === "check" ? " (checked against the query)" : " (the AI's note)"}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Roles and users whose policies grant admin but whose SCPs were
              not read: never counted as admin, and said so beside the answer. */}
          {answered.result.admin_unconfirmed?.note && (
            <p className="flex items-start gap-1 rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-[11px] text-amber">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden />
              <span>Admin unconfirmed: {answered.result.admin_unconfirmed.note}</span>
            </p>
          )}

          {/* The graph-coverage caveat MCP graph_query gives the same answer:
              a pruned type, an unread type filter, a substituted type. */}
          {!warningsShownByCaller && (answered.result.warnings ?? []).map((w) => (
            <p key={w} role="note" className="flex items-start gap-1 rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-[11px] text-amber">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden />
              <span>{w}</span>
            </p>
          ))}

          <details>
            <summary className="cursor-pointer text-[11px] text-text-3 hover:text-text-2">Generated Cypher</summary>
            <pre className="mt-1 overflow-x-auto rounded bg-surface-2 px-2 py-1.5 font-mono text-[11px] leading-relaxed text-teal">
              {answered.cypher}
            </pre>
          </details>
        </div>
      )}
    </div>
  );
}
