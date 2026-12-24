// QueryClient factory shared by main.tsx and the test harness, so tests run
// with the same global error handling as the app.
//
// Global 401 handling: AppShell shows the sign-in screen when the ["me"] query
// (staleTime 5 min) answers 401, and stays mounted across navigation, so an expired or revoked session would
// otherwise leave the shell up with every panel failing. Any 401 from a query
// or mutation (or a raw fetch via notifyUnauthorized) marks the session expired
// and resets ["me"]; its refetch then fails and AppShell renders the login
// screen in place. The URL is untouched, so signing back in lands on the page
// the user was on. Chat history is cleared at the same moment (lib/chatStorage).
import { MutationCache, QueryCache, QueryClient, type QueryClientConfig } from "@tanstack/react-query";
import { isGraphRestarting, isUnauthorized } from "./api";
import { clearChatStorage } from "./chatStorage";

export const ME_KEY = ["me"] as const;
export const SESSION_EXPIRED_KEY = ["session-expired"] as const;

// Mutations whose 401 is an answer, not session expiry (bad credentials on the
// login form) opt out with `meta: { skipAuthRedirect: true }`.
declare module "@tanstack/react-query" {
  interface Register {
    mutationMeta: { skipAuthRedirect?: boolean };
    queryMeta: { skipAuthRedirect?: boolean };
  }
}

export function handleUnauthorized(qc: QueryClient) {
  // Already signed out (the me query itself is failing) — nothing to do, and
  // resetting again would loop.
  const me = qc.getQueryState(ME_KEY);
  if (me?.status === "error" && me.fetchStatus === "idle") return;
  // The shell renders the page while the first /me is still in flight, so a
  // page read can 401 before /me answers. That is not an expired session:
  // /me's own 401 shows the sign-in screen.
  if (!me || me.status === "pending") return;
  clearChatStorage();
  qc.setQueryData(SESSION_EXPIRED_KEY, true);
  void qc.resetQueries({ queryKey: ME_KEY, exact: true });
}

function isMeKey(key: readonly unknown[]) {
  return key.length === 1 && key[0] === ME_KEY[0];
}

// A graph engine that is restarting (a worker deploy takes about two minutes)
// or loading the graph comes back by itself: such a read retries for about
// that long with backoff, 1 s doubling to 30 s. Any other failure keeps
// TanStack's default of three retries.
const GRAPH_RESTART_RETRIES = 8;

export function graphAwareRetry(failures: number, error: unknown): boolean {
  return failures < (isGraphRestarting(error) ? GRAPH_RESTART_RETRIES : 3);
}

export function retryBackoff(attempt: number): number {
  return Math.min(1000 * 2 ** attempt, 30_000);
}

// graphReadRetry retries a graph read only while the engine is restarting:
// for a read-only Cypher mutation (which TanStack never retries by default)
// and a query that opts out of the default retries for every other failure.
export const graphReadRetry = {
  retry: (failures: number, error: unknown) => isGraphRestarting(error) && failures < GRAPH_RESTART_RETRIES,
  retryDelay: retryBackoff,
};

export function createQueryClient(config: QueryClientConfig = {}): QueryClient {
  const queries = config.defaultOptions?.queries ?? {};
  const qc: QueryClient = new QueryClient({
    ...config,
    defaultOptions: {
      ...config.defaultOptions,
      queries: { retry: graphAwareRetry, retryDelay: retryBackoff, ...queries },
    },
    queryCache: new QueryCache({
      onError: (error, query) => {
        if (!isUnauthorized(error) || isMeKey(query.queryKey) || query.meta?.skipAuthRedirect) return;
        handleUnauthorized(qc);
      },
    }),
    mutationCache: new MutationCache({
      onError: (error, _vars, _ctx, mutation) => {
        if (!isUnauthorized(error) || mutation.meta?.skipAuthRedirect) return;
        handleUnauthorized(qc);
      },
    }),
  });
  return qc;
}
