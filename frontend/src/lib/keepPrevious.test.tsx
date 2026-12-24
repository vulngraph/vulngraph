import type { ReactNode } from "react";
import { http, HttpResponse } from "msw";
import { QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { testClient } from "../test/render";
import { useFindingClusters, useFindings, type FindingFilter } from "./queries";

function wrapper({ children }: { children: ReactNode }) {
  const client = testClient();
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

// A filter change keeps the previous rows up, flagged as placeholder, until the
// new filter's first page lands; then the flag drops and the rows are the new
// filter's own.
test("useFindings keeps the previous filter's rows, flagged, until the new page lands", async () => {
  let release: () => void = () => {};
  const held = new Promise<void>((r) => (release = r));
  server.use(
    http.get("/api/findings", async ({ request }) => {
      const sev = new URL(request.url).searchParams.get("severity");
      if (sev === "low") await held;
      return HttpResponse.json({ items: [{ id: sev ?? "all" }], next_cursor: "" });
    }),
  );
  const { result, rerender } = renderHook(({ f }: { f: FindingFilter }) => useFindings(f), {
    wrapper,
    initialProps: { f: {} },
  });
  await waitFor(() => expect(result.current.data?.pages[0].items[0].id).toBe("all"));
  expect(result.current.isPlaceholderData).toBe(false);

  rerender({ f: { severity: "low" } });
  await waitFor(() => expect(result.current.isFetching).toBe(true));
  expect(result.current.isPlaceholderData).toBe(true);
  expect(result.current.isLoading).toBe(false);
  expect(result.current.data?.pages[0].items[0].id).toBe("all");

  release();
  await waitFor(() => expect(result.current.isPlaceholderData).toBe(false));
  expect(result.current.data?.pages[0].items[0].id).toBe("low");
});

test("useFindingClusters keeps the previous clusters, flagged, across a filter change", async () => {
  let release: () => void = () => {};
  const held = new Promise<void>((r) => (release = r));
  server.use(
    http.get("/api/findings/clusters", async ({ request }) => {
      const source = new URL(request.url).searchParams.get("source");
      if (source) await held;
      return HttpResponse.json({ items: [{ check_id: source ?? "any" }], total_checks: 1, truncated: false });
    }),
  );
  const { result, rerender } = renderHook(({ source }: { source?: string }) => useFindingClusters({ source }), {
    wrapper,
    initialProps: { source: undefined as string | undefined },
  });
  await waitFor(() => expect(result.current.data?.items[0].check_id).toBe("any"));

  rerender({ source: "cspm" });
  await waitFor(() => expect(result.current.isPlaceholderData).toBe(true));
  expect(result.current.data?.items[0].check_id).toBe("any");

  release();
  await waitFor(() => expect(result.current.data?.items[0].check_id).toBe("cspm"));
  expect(result.current.isPlaceholderData).toBe(false);
});
