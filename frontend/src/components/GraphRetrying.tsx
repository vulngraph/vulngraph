import { isGraphRestarting } from "../lib/api";

// The slice of a TanStack query or mutation that says it is retrying.
// TanStack sets `error` only once the last attempt fails; until then a
// failed attempt shows only in failureReason/failureCount.
export interface RetryState {
  failureReason: unknown;
  failureCount: number;
  isPending?: boolean;
  isFetching?: boolean;
}

// graphRetryText says the graph engine is restarting and which attempt is
// running, while a graph read retries after its 503; null otherwise.
export function graphRetryText(s: RetryState): string | null {
  const running = s.isFetching ?? s.isPending ?? false;
  if (!running || s.failureCount === 0 || !isGraphRestarting(s.failureReason)) return null;
  return `The graph engine is restarting, retrying (attempt ${s.failureCount + 1})…`;
}

// GraphRetrying renders graphRetryText, or nothing.
export function GraphRetrying({ state }: { state: RetryState }) {
  const text = graphRetryText(state);
  if (!text) return null;
  return (
    <p role="status" className="text-[11px] text-amber">
      {text}
    </p>
  );
}
