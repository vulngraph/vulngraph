import { http, HttpResponse } from "msw";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { QueryClientProvider } from "@tanstack/react-query";
import { renderWithClient, testClient } from "../test/render";
import { RuntimeEvents, canReceiveRuntimeEvents, commandLine } from "./RuntimeEvents";

const falco = {
  source: "falco",
  rule: "Terminal shell in container",
  severity: "Notice",
  first_seen: "2026-12-01T10:00:00Z",
  last_seen: "2026-12-08T09:00:00Z",
  active_hours: 3,
  latest: {
    namespace: "shop",
    pod: "web-7d9-abc",
    container: "web",
    image: "shop/web:1.4",
    node: "node-1",
    binary: "/bin/sh",
    args: "sh -c <script>alert(1)</script>",
    message: "A shell was spawned in a container",
  },
};
const tetragon = {
  source: "tetragon",
  rule: "process_exec",
  first_seen: "2026-12-07T10:00:00Z",
  last_seen: "2026-12-07T11:00:00Z",
  active_hours: 1,
  latest: { pod: "web-7d9-abc", binary: "/usr/bin/curl", args: "http://x.example" },
};

const events = (rows: unknown[], hasMore = false) =>
  http.get("/api/assets/k-1/runtime-events", () =>
    HttpResponse.json({ asset_id: "k-1", window_days: 7, events: rows, has_more: hasMore }),
  );

function renderEvents() {
  return renderWithClient(<RuntimeEvents assetId="k-1" />);
}

test("renders each rule with its source, severity, activity and latest sample", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon]));
  renderEvents();

  expect(await screen.findByText("Terminal shell in container")).toBeInTheDocument();
  expect(screen.getByText("falco")).toBeInTheDocument();
  expect(screen.getByText("Notice")).toBeInTheDocument();
  expect(screen.getByText(/3 active hours/)).toBeInTheDocument();
  expect(screen.getByText(/1 active hour\b/)).toBeInTheDocument();
  expect(screen.getByText("web-7d9-abc · web")).toBeInTheDocument();
  expect(screen.getByText(/^sh -c /)).toBeInTheDocument();
  expect(screen.getByText("tetragon")).toBeInTheDocument();
  expect(screen.getByText(/do not change scores/)).toBeInTheDocument();
});

test("shows the sample text as plain text, never as markup", async () => {
  server.use(meHandler("viewer"), events([falco]));
  const { container } = renderEvents();

  const block = await screen.findByText(/sh -c <script>alert\(1\)<\/script>/);
  expect(block.tagName).toBe("PRE");
  expect(await screen.findByText("A shell was spawned in a container")).toBeInTheDocument();
  expect(container.querySelector("script")).toBeNull();
});

test("a sensor that gave no severity shows none", async () => {
  server.use(meHandler("viewer"), events([tetragon]));
  renderEvents();

  expect(await screen.findByText("process_exec")).toBeInTheDocument();
  expect(screen.queryByText("Notice")).not.toBeInTheDocument();
});

test("says so when more rules exist than are listed", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon], true));
  renderEvents();

  expect(await screen.findByText(/Showing the first 2 rules, most severe first\. More exist/)).toBeInTheDocument();
});

test("a complete list makes no such claim", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon]));
  renderEvents();

  expect(await screen.findByText("process_exec")).toBeInTheDocument();
  expect(screen.queryByText(/More exist/)).not.toBeInTheDocument();
});

test("an empty list says so without claiming the workload is quiet", async () => {
  server.use(meHandler("viewer"), events([]));
  renderEvents();

  expect(await screen.findByText(/No runtime events in the last 7 days/)).toBeInTheDocument();
  expect(screen.getByText(/does not show the workload was quiet/)).toBeInTheDocument();
});

test("a failed read is an error, never an empty list", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/k-1/runtime-events", () => HttpResponse.json({ detail: "failed to read runtime events" }, { status: 500 })),
  );
  renderEvents();

  expect(await screen.findByRole("alert")).toHaveTextContent(/Could not load runtime events/);
  expect(screen.queryByText(/No runtime events/)).not.toBeInTheDocument();
});

test("only Kubernetes workloads, pods and clusters can receive events", () => {
  for (const t of ["k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job", "k8s_pod", "k8s_cluster"]) {
    expect(canReceiveRuntimeEvents(t)).toBe(true);
  }
  for (const t of ["ec2_instance", "k8s_namespace", "k8s_service_account", "container", undefined]) {
    expect(canReceiveRuntimeEvents(t)).toBe(false);
  }
});

const rule = (n: number, over: Record<string, unknown> = {}) => ({
  ...tetragon,
  rule: `rule-${n}`,
  latest: { pod: "web-7d9-abc", binary: "/usr/bin/x", args: `--n ${n}` },
  ...over,
});

test("shows the first three rules and expands the rest on request", async () => {
  server.use(meHandler("viewer"), events([1, 2, 3, 4, 5, 6].map((n) => rule(n))));
  renderEvents();

  expect(await screen.findByText("rule-1")).toBeInTheDocument();
  expect(screen.getByText("rule-3")).toBeInTheDocument();
  expect(screen.queryByText("rule-4")).not.toBeInTheDocument();
  const all = screen.getByRole("button", { name: "Show all 6" });
  expect(all).toHaveAttribute("aria-expanded", "false");

  fireEvent.click(all);
  expect(screen.getByText("rule-6")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Show fewer" }));
  expect(screen.queryByText("rule-4")).not.toBeInTheDocument();
});

test("three or fewer rules have no expand button", async () => {
  server.use(meHandler("viewer"), events([rule(1), rule(2), rule(3)]));
  renderEvents();

  expect(await screen.findByText("rule-3")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Show all/ })).not.toBeInTheDocument();
});

test("the list collapses again when the asset changes", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/:id/runtime-events", ({ params }) =>
      HttpResponse.json({ asset_id: params.id, window_days: 7, events: [1, 2, 3, 4].map((n) => rule(n)), has_more: false }),
    ),
  );
  const client = testClient();
  const view = (id: string) => (
    <QueryClientProvider client={client}>
      <RuntimeEvents assetId={id} />
    </QueryClientProvider>
  );
  const { rerender } = render(view("k-1"));
  fireEvent.click(await screen.findByRole("button", { name: "Show all 4" }));
  expect(screen.getByText("rule-4")).toBeInTheDocument();

  rerender(view("k-2"));
  expect(await screen.findByRole("button", { name: "Show all 4" })).toBeInTheDocument();
  expect(screen.queryByText("rule-4")).not.toBeInTheDocument();
});

test("the has-more note stays alongside the expand button", async () => {
  server.use(meHandler("viewer"), events([1, 2, 3, 4].map((n) => rule(n)), true));
  renderEvents();

  expect(await screen.findByRole("button", { name: "Show all 4" })).toBeInTheDocument();
  expect(screen.getByText(/More exist/)).toBeInTheDocument();
});

test("a long message is clamped with a per-entry Show more toggle", async () => {
  const long = "word ".repeat(100).trim();
  server.use(meHandler("viewer"), events([rule(1, { latest: { binary: "/usr/bin/x", message: long } }), rule(2, { latest: { message: "short" } })]));
  renderEvents();

  const message = await screen.findByText(long);
  expect(message).toHaveClass("line-clamp-4");
  const toggle = screen.getByRole("button", { name: /Show more.*rule-1/ });
  expect(screen.queryByRole("button", { name: /Show more.*rule-2/ })).not.toBeInTheDocument();
  expect(toggle).toHaveAttribute("aria-expanded", "false");

  fireEvent.click(toggle);
  expect(message).not.toHaveClass("line-clamp-4");
  expect(within(message.parentElement as HTMLElement).getByRole("button", { name: /Show less.*rule-1/ })).toHaveAttribute("aria-expanded", "true");
});

test("the command line is the binary then its arguments, without repeating the binary", () => {
  expect(commandLine("/usr/bin/curl", "-s http://x.example")).toBe("/usr/bin/curl -s http://x.example");
  expect(commandLine("/usr/bin/bash", "bash -i")).toBe("bash -i");
  expect(commandLine("/usr/bin/curl", "/usr/bin/curl -s")).toBe("/usr/bin/curl -s");
  expect(commandLine("/usr/bin/cat", "")).toBe("/usr/bin/cat");
  expect(commandLine(undefined, "-x")).toBe("-x");
  expect(commandLine(undefined, undefined)).toBe("");
});
