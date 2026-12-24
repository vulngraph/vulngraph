import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { APIError, GRAPH_RESTARTING_MESSAGE, api, isGraphRestarting } from "./api";
import { graphAwareRetry, graphReadRetry, retryBackoff } from "./queryClient";

const restarting = new APIError(503, "x", { detail: "graph engine unavailable: the graph worker refused the connection; it may be restarting" });
const other503 = new APIError(503, "x", { detail: "the service is overloaded" });

// A graph read that meets the engine restarting says so, with the server's
// reason, instead of a generic failure.
test("a graph 503 reads as the engine restarting, with its reason", async () => {
  server.use(http.post("/api/graph/cypher", () => HttpResponse.json(
    { status: 503, detail: "graph engine unavailable: the graph worker refused the connection; it may be restarting" }, { status: 503 })));
  const err = await api.post("/api/graph/cypher", { query: "MATCH (n) RETURN n" }).catch((e) => e);
  expect(isGraphRestarting(err)).toBe(true);
  expect((err as Error).message).toBe(`${GRAPH_RESTARTING_MESSAGE} (the graph worker refused the connection; it may be restarting)`);
});

// It retries for about as long as a worker deploy takes, backing off from 1 s
// to 30 s; any other failure keeps three retries, and a Cypher mutation
// retries only while the engine is restarting.
test("graph restarts retry with backoff; other failures keep the default", () => {
  expect(isGraphRestarting(other503)).toBe(false);
  expect(graphAwareRetry(7, restarting)).toBe(true);
  expect(graphAwareRetry(8, restarting)).toBe(false);
  expect(graphAwareRetry(2, other503)).toBe(true);
  expect(graphAwareRetry(3, other503)).toBe(false);
  expect(graphReadRetry.retry(0, other503)).toBe(false);
  expect(graphReadRetry.retry(7, restarting)).toBe(true);
  expect([0, 1, 2, 3, 4, 5, 6].map(retryBackoff)).toEqual([1000, 2000, 4000, 8000, 16000, 30000, 30000]);
});
