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
  severity: "notice",
  first_seen: "2026-12-01T10:00:00Z",
  last_seen: "2026-12-08T09:00:00Z",
  active_hours: 3,
  active_hour_starts: ["2026-12-03T09:00:00Z", "2026-12-05T09:00:00Z", "2026-12-08T09:00:00Z"],
  latest: {
    namespace: "shop",
    pod: "web-7d9-abc",
    container: "web",
    image: "shop/web:1.4",
    node: "node-1",
    binary: "/bin/sh",
    args: "sh -c <script>alert(1)</script>",
    message: "09:02:11.123456789: Notice A shell was spawned in a container (user=root pod=web)",
  },
};
const tetragon = {
  source: "tetragon",
  rule: "process_exec",
  first_seen: "2026-12-07T10:00:00Z",
  last_seen: "2026-12-07T11:00:00Z",
  active_hours: 1,
  active_hour_starts: ["2026-12-07T10:00:00Z"],
  latest: { pod: "web-7d9-abc", binary: "/usr/bin/curl", args: "http://x.example" },
};

const events = (rows: unknown[], hasMore = false) =>
  http.get("/api/assets/k-1/runtime-events", () =>
    HttpResponse.json({ asset_id: "k-1", window_days: 7, events: rows, has_more: hasMore }),
  );

function renderEvents() {
  return renderWithClient(<RuntimeEvents assetId="k-1" />);
}

test("a card shows the title, sensor, severity badge, activity and context chips", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon]));
  renderEvents();

  expect(await screen.findByText("Terminal shell in container")).toBeInTheDocument();
  expect(screen.getByText("Falco", { selector: "li span" })).toBeInTheDocument();
  expect(screen.getByText("notice", { selector: "li span" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Active in 3 of the last 168 hours" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Active in 1 of the last 168 hours" })).toBeInTheDocument();
  expect(screen.getAllByTitle("pod: web-7d9-abc")).toHaveLength(2);
  expect(screen.getByTitle("image: shop/web:1.4")).toBeInTheDocument();
  expect(screen.getByTitle("node: node-1")).toBeInTheDocument();
  expect(screen.queryByTitle(/^namespace:/)).not.toBeInTheDocument();
  expect(screen.getByText(/do not change scores/)).toBeInTheDocument();
});

test("the header counts rules by severity, names the sensors and the newest last seen", async () => {
  const warn = { ...falco, rule: "Other", severity: "warning" };
  server.use(meHandler("viewer"), events([falco, warn, tetragon]));
  renderEvents();

  expect(await screen.findByText("3 rules")).toBeInTheDocument();
  const header = screen.getByText("3 rules").parentElement as HTMLElement;
  expect(within(header).getByText("notice").nextSibling).toHaveTextContent("1");
  expect(within(header).getByText("warning").nextSibling).toHaveTextContent("1");
  expect(within(header).queryByText("critical")).not.toBeInTheDocument();
  expect(within(header).getByText("no severity").nextSibling).toHaveTextContent("1");
  expect(within(header).getByText("Falco, Tetragon")).toBeInTheDocument();
  expect(within(header).getByText(/^last seen /)).toBeInTheDocument();
});

test("a rule with no severity has no severity badge", async () => {
  server.use(meHandler("viewer"), events([tetragon]));
  renderEvents();

  expect(await screen.findByText("Process started")).toBeInTheDocument();
  const card = screen.getByRole("listitem");
  expect(within(card).queryByText(/notice|warning|critical|no severity/i)).not.toBeInTheDocument();
});

test("a Tetragon event kind gets a readable title with the raw name beside it; a policy name stays", async () => {
  server.use(meHandler("viewer"), events([tetragon, { ...tetragon, rule: "network-egress-watch" }]));
  renderEvents();

  expect(await screen.findByText("Process started")).toBeInTheDocument();
  expect(screen.getByText("process_exec")).toBeInTheDocument();
  expect(screen.getByText("network-egress-watch")).toBeInTheDocument();
});

test("the what-happened line is built from a probe, with a fallback to the message", async () => {
  const probe = (rule: string, message: string) => ({ ...tetragon, rule, latest: { pod: "p", message } });
  server.use(
    meHandler("viewer"),
    events([
      probe("net", "tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP family=AF_INET"),
      probe("file", "security_file_permission path=/etc/shadow arg1=4"),
      probe("odd", "something the parser does not know"),
    ]),
  );
  renderEvents();

  expect(await screen.findByText("Connection to 203.0.113.9:80 (TCP)")).toBeInTheDocument();
  expect(screen.getByText("File access: /etc/shadow")).toBeInTheDocument();
  expect(screen.getByText("something the parser does not know")).toBeInTheDocument();
});

test("Falco's time and priority are not repeated, the raw message stays in Details", async () => {
  server.use(meHandler("viewer"), events([falco]));
  renderEvents();

  expect(await screen.findByText("A shell was spawned in a container")).toBeInTheDocument();
  expect(screen.queryByText(/09:02:11/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Details for Terminal shell in container" }));
  expect(screen.getByText("09:02:11.123456789: Notice A shell was spawned in a container (user=root pod=web)")).toBeInTheDocument();
});

test("a Falco message that does not match the prefix pattern is shown unchanged", async () => {
  server.use(meHandler("viewer"), events([{ ...falco, latest: { ...falco.latest, message: "Notice: plain text" } }]));
  renderEvents();

  expect(await screen.findByText("Notice: plain text")).toBeInTheDocument();
});

test("Details opens and closes the full list of sample fields", async () => {
  server.use(meHandler("viewer"), events([falco]));
  renderEvents();

  const toggle = await screen.findByRole("button", { name: "Details for Terminal shell in container" });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByText("Arguments")).not.toBeInTheDocument();
  fireEvent.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  const list = document.getElementById(toggle.getAttribute("aria-controls") as string) as HTMLElement;
  expect(within(list).getByText("Namespace").nextSibling).toHaveTextContent("shop");
  expect(within(list).getByText("Node").nextSibling).toHaveTextContent("node-1");
  fireEvent.click(toggle);
  expect(screen.queryByText("Arguments")).not.toBeInTheDocument();
});

test("shows the sample text as plain text, never as markup", async () => {
  server.use(meHandler("viewer"), events([falco]));
  const { container } = renderEvents();

  const block = await screen.findByText(/sh -c <script>alert\(1\)<\/script>/);
  expect(block.tagName).toBe("PRE");
  expect(container.querySelector("script")).toBeNull();
});

test("says so when more rules exist than are listed", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon], true));
  renderEvents();

  expect(await screen.findByText(/Showing the first 2 rules, most severe first\. More exist/)).toBeInTheDocument();
});

test("a complete list makes no such claim", async () => {
  server.use(meHandler("viewer"), events([falco, tetragon]));
  renderEvents();

  expect(await screen.findByText("Process started")).toBeInTheDocument();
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

test("the command line is the binary then its arguments, without repeating the binary", () => {
  expect(commandLine("/usr/bin/curl", "-s http://x.example")).toBe("/usr/bin/curl -s http://x.example");
  expect(commandLine("/usr/bin/bash", "bash -i")).toBe("bash -i");
  expect(commandLine("/usr/bin/curl", "/usr/bin/curl -s")).toBe("/usr/bin/curl -s");
  expect(commandLine("/usr/bin/cat", "")).toBe("/usr/bin/cat");
  expect(commandLine(undefined, "-x")).toBe("-x");
  expect(commandLine(undefined, undefined)).toBe("");
});
