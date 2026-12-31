import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { server } from "../test/setup";
import { createQueryClient } from "../lib/queryClient";
import { DecisionDetailPanel } from "./DecisionDetailPanel";
import type { Decision } from "../lib/api";

vi.mock("@tanstack/react-router", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tanstack/react-router")>()),
  Link: ({ children, to }: { children: React.ReactNode; to: string }) => <a href={to}>{children}</a>,
}));

test("opens wide AI with decision and finding context; historic rows link to finding", async () => {
  server.use(http.get("/api/auth/me", () => HttpResponse.json({ id: "u", role: "admin" })), http.get("/api/findings/f-1", () => HttpResponse.json({ id: "f-1", severity: "high", score: 80, score_band: "high", known_exploited: true })));
  const decision: Decision = { id: "d-1", ts: "2026-01-01T00:00:00Z", actor: "agent", action: "observe", target_type: "finding", target_id: "f-1", target_resource: "resource", target_title: "Finding", confidence_reason: "unknown", details: JSON.stringify({ action_class: "observe", summary: "summary", cove_concerns: ["concern"] }) };
  const client = createQueryClient({ defaultOptions: { queries: { retry: false } } });
  const opened = vi.fn();
  window.addEventListener("graph:chat-open", opened);
  const onClose = vi.fn();
  render(<QueryClientProvider client={client}><DecisionDetailPanel decision={decision} onClose={onClose} /></QueryClientProvider>);
  expect(screen.getByText("Open finding")).toBeInTheDocument();
  await waitFor(() => expect(client.getQueryData(["finding", "f-1"])).toBeDefined());
  fireEvent.click(screen.getByRole("button", { name: /Refine \/ Risk-accept with AI/ }));
  expect(onClose).toHaveBeenCalled();
  const detail = (opened.mock.calls[0][0] as CustomEvent).detail;
  expect(detail.wide).toBe(true);
  expect(JSON.parse(detail.context)).toMatchObject({ finding_id: "f-1", resource: "resource", severity: "high", score: 80, known_exploited: true, details: { cove_concerns: ["concern"] } });
  window.removeEventListener("graph:chat-open", opened);
});
