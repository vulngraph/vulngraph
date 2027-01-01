import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { expect, test } from "vitest";
import { testClient } from "../test/render";
import { DispositionCard, type Disposition } from "./DispositionCard";

test.each([
  [{ kind: "suppress", reason: "reason", days: 7, finding_id: "f/1", applied: true }, "View finding →", "/investigate/findings/f%2F1"],
  [{ kind: "accept_risk", reason: "reason", days: 7, applied: true }, "View decisions →", "/decisions"],
  [{ kind: "compliance_exception", reason: "reason", days: 7, applied: true }, "View compliance →", "/compliance"],
] as const)("applied disposition navigates through the router", async (draft, label, expected) => {
  const root = createRootRoute({ component: () => <><DispositionCard draft={draft as Disposition} onApplied={() => {}} /><Outlet /></> });
  const routes = ["/", "/investigate/findings/$id", "/decisions", "/compliance"].map((path) => createRoute({ getParentRoute: () => root, path, component: () => <div>Destination</div> }));
  const router = createRouter({ routeTree: root.addChildren(routes), history: createMemoryHistory({ initialEntries: ["/"] }) });
  const client = testClient();
  render(<QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>);
  const link = await screen.findByRole("link", { name: label });
  expect(link).toHaveAttribute("href", expected);
  fireEvent.click(link);
  await screen.findByText("Destination");
  expect(router.state.location.pathname).toBe(expected);
});
