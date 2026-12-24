import { http, HttpResponse } from "msw";
import { useMutation } from "@tanstack/react-query";
import { screen } from "@testing-library/react";
import { useEffect } from "react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { renderWithClient } from "../test/render";
import { APIError, api } from "../lib/api";
import { graphReadRetry } from "../lib/queryClient";
import { GraphRetrying, graphRetryText } from "./GraphRetrying";

const restarting = new APIError(503, "x", { detail: "graph engine unavailable: the graph worker refused the connection; it may be restarting" });

// While a graph read retries after the engine's 503 the page says so, with
// the attempt; TanStack sets `error` only once the retries are spent.
test("the retry state names the restart and the attempt, and nothing else", () => {
  expect(graphRetryText({ failureReason: restarting, failureCount: 1, isPending: true })).toBe(
    "The graph engine is restarting, retrying (attempt 2)…");
  expect(graphRetryText({ failureReason: restarting, failureCount: 3, isFetching: true })).toContain("attempt 4");
  expect(graphRetryText({ failureReason: restarting, failureCount: 1, isPending: false })).toBeNull();
  expect(graphRetryText({ failureReason: null, failureCount: 0, isPending: true })).toBeNull();
  expect(graphRetryText({ failureReason: new APIError(503, "x", { detail: "overloaded" }), failureCount: 1, isPending: true })).toBeNull();
});

function CypherRun() {
  const run = useMutation({
    mutationFn: () => api.post("/api/graph/cypher", { query: "MATCH (n) RETURN n" }),
    ...graphReadRetry,
  });
  useEffect(() => { run.mutate(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return <GraphRetrying state={run} />;
}

test("a Cypher run that meets the engine restarting shows it is retrying", async () => {
  server.use(http.post("/api/graph/cypher", () => HttpResponse.json(
    { status: 503, detail: "graph engine unavailable: the graph worker refused the connection; it may be restarting" }, { status: 503 })));
  renderWithClient(<CypherRun />);
  expect(await screen.findByRole("status")).toHaveTextContent("The graph engine is restarting, retrying (attempt 2)…");
});
