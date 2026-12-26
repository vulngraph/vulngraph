import type { ReactNode } from "react";
import { http, HttpResponse } from "msw";
import { QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { createQueryClient } from "./queryClient";
import { useBlastRadius } from "./queries";

// The app's own client (default retries on), not the test harness's
// retry-off one, so the hook's retry policy is what is under test.
function wrapper({ children }: { children: ReactNode }) {
  const client = createQueryClient({ defaultOptions: { queries: { retryDelay: 0 } } });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

// 422 "not measured" for an unwalkable type is the answer: it is not asked
// again, so the notice shows at once instead of after the retry backoff.
test("useBlastRadius treats a 422 as final", async () => {
  let calls = 0;
  server.use(
    http.get("/api/assets/:id/blast-radius", () => {
      calls++;
      return HttpResponse.json({ detail: "reachability not measured" }, { status: 422 });
    }),
  );
  const { result } = renderHook(() => useBlastRadius("bucket-1"), { wrapper });
  await waitFor(() => expect(result.current.isError).toBe(true));
  expect(calls).toBe(1);
});

// A server failure, a timeout and a rate limit still retry.
test.each([500, 408, 429])("useBlastRadius retries a %i", async (status) => {
  let calls = 0;
  server.use(
    http.get("/api/assets/:id/blast-radius", () => {
      calls++;
      return HttpResponse.json({ detail: "try later" }, { status });
    }),
  );
  const { result } = renderHook(() => useBlastRadius("bucket-1"), { wrapper });
  await waitFor(() => expect(result.current.isError).toBe(true));
  expect(calls).toBe(4);
});
