import { http, HttpResponse } from "msw";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { QueryClientProvider } from "@tanstack/react-query";
import { expiryAfterDays, expiryFromISO } from "../lib/expiry";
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
  expect(screen.getByRole("img", { name: "Active in 3 hours of the last 7 days" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Active in 1 hour of the last 7 days" })).toBeInTheDocument();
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

test("the what-happened line is built from the sample's typed fields, with a fallback to the message", async () => {
  const probe = (rule: string, latest: Record<string, unknown>) => ({ ...tetragon, rule, latest: { pod: "p", ...latest } });
  server.use(
    meHandler("viewer"),
    events([
      probe("net", { message: "tcp_connect daddr=203.0.113.9 dport=80", dest_addr: "203.0.113.9", dest_port: 80, protocol: "IPPROTO_TCP" }),
      probe("file", { message: "security_file_permission path=/etc/shadow", path: "/etc/shadow" }),
      probe("odd", { message: "something the parser does not know" }),
    ]),
  );
  renderEvents();

  expect(await screen.findByText("Connection to 203.0.113.9:80 (TCP)")).toBeInTheDocument();
  expect(screen.getByText("File access: /etc/shadow")).toBeInTheDocument();
  expect(screen.getByText("something the parser does not know")).toBeInTheDocument();
});

test("a file path that spells out a destination is a file access, and a string cannot override the real destination", async () => {
  const forged = '/tmp/a daddr=203.0.113.9 dport=443';
  const probe = (rule: string, latest: Record<string, unknown>) => ({ ...tetragon, rule, latest: { pod: "p", ...latest } });
  server.use(
    meHandler("viewer"),
    events([
      probe("forged-path", { message: `fn path="${forged}"`, path: forged }),
      probe("real-dest", {
        message: 'fn daddr=198.51.100.7 dport=22 arg1="x daddr=203.0.113.9 dport=443"',
        dest_addr: "198.51.100.7",
        dest_port: 22,
      }),
    ]),
  );
  renderEvents();

  expect(await screen.findByText(`File access: ${forged}`)).toBeInTheDocument();
  expect(screen.getByText("Connection to 198.51.100.7:22")).toBeInTheDocument();
  expect(screen.queryByText(/Connection to 203\.0\.113\.9/)).not.toBeInTheDocument();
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
  expect(screen.getByText(/Sensor coverage is unknown/)).toBeInTheDocument();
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

// ── Seen before, expected marks and Ask AI ───────────────────────────────────

const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
const ahead = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const seen = (over: Record<string, unknown> = {}) => ({
  ...falco,
  first_seen: ago(6 * DAY),
  last_seen: ago(2 * HOUR),
  active_days: 4,
  active_hour_starts: [ago(2 * HOUR)],
  ...over,
});

const REV = "11111111-1111-4111-8111-111111111111";
const WORKLOAD = "prod/deployment/shop/web";
const WORKLOAD_PATH = "/api/assets/prod%2Fdeployment%2Fshop%2Fweb/runtime-events/expected";

const mark = (over: Record<string, unknown> = {}) => ({
  asset_id: "k-1",
  revision: REV,
  status: "confirmed",
  reason: "release job opens a shell",
  set_by: "alice@example.com",
  author_kind: "person",
  set_at: ago(DAY),
  expires_at: ahead(20),
  expired: false,
  ...over,
});

const eventsWith = (rows: unknown[], known = true, markAssetId = "k-1") =>
  http.get("/api/assets/k-1/runtime-events", () =>
    HttpResponse.json({
      asset_id: "k-1",
      mark_asset_id: markAssetId,
      window_days: 7,
      events: rows,
      has_more: false,
      expectations_known: known,
    }),
  );

const second = (over: Record<string, unknown> = {}) => ({ ...seen(), rule: "Read sensitive file", severity: "warning", ...over });

test("each card says how often and since when the rule was seen", async () => {
  server.use(
    meHandler("viewer"),
    eventsWith([
      seen(),
      second({ rule: "Once", active_days: 1, first_seen: ago(2 * HOUR) }),
      second({ rule: "Yesterday", active_days: 1, first_seen: ago(DAY + HOUR) }),
    ]),
  );
  renderEvents();

  expect(await screen.findByText("Seen on 4 days in the last week · first seen 6 days ago")).toBeInTheDocument();
  expect(screen.getByText("First seen 2 hours ago")).toBeInTheDocument();
  expect(screen.getByText("First seen 1 day ago")).toBeInTheDocument();
});

test("a confirmed mark shows the chip and the reason, keeps the severity, and sorts last under a divider", async () => {
  server.use(
    meHandler("viewer"),
    eventsWith([seen({ expected: mark() }), second({ rule: "Plain" }), second({ rule: "Other" })]),
  );
  renderEvents();

  expect(await screen.findByText("Plain")).toBeInTheDocument();
  const cards = screen.getAllByRole("listitem").filter((li) => li.tagName === "LI" && !li.getAttribute("role"));
  expect(cards.map((c) => within(c).getByText(/^(Terminal shell in container|Plain|Other)$/).textContent)).toEqual([
    "Plain",
    "Other",
    "Terminal shell in container",
  ]);
  expect(screen.getByRole("separator")).toHaveTextContent("Expected (1)");
  const card = cards[2];
  expect(within(card).getByText("Expected")).toBeInTheDocument();
  expect(within(card).getByText("notice")).toBeInTheDocument();
  expect(card.className).toContain("border-l-sky");
  expect(within(card).getByText(/^Expected until .* — release job opens a shell · set by alice@example\.com$/)).toBeInTheDocument();
  expect(within(cards[0]).queryByText("Expected")).not.toBeInTheDocument();
});

test("a marked rule is sorted last even if the server sent it first", async () => {
  server.use(meHandler("viewer"), eventsWith([seen({ expected: mark() }), second()]));
  renderEvents();

  const titles = await screen.findAllByText(/^(Terminal shell in container|Read sensitive file)$/);
  expect(titles.map((t) => t.textContent)).toEqual(["Read sensitive file", "Terminal shell in container"]);
});

test("a proposed mark is a suggestion: no chip, no divider, Confirm and Dismiss for an admin only", async () => {
  const rows = [seen({ expected: mark({ status: "proposed", author_kind: "agent", set_by: "mcp:a@b.example" }) })];
  server.use(meHandler("viewer"), eventsWith(rows));
  const view = renderEvents();

  expect(await screen.findByText(/^Suggested as expected by an agent \(mcp:a@b\.example\) until .*: release job opens a shell$/)).toBeInTheDocument();
  expect(screen.queryByText("Expected", { selector: "li span" })).not.toBeInTheDocument();
  expect(screen.queryByRole("separator")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
  view.unmount();

  server.use(meHandler("admin"), eventsWith(rows));
  renderEvents();
  expect(await screen.findByRole("button", { name: "Confirm" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
});

test("an admin confirms a suggestion and the request names the rule and the revision read", async () => {
  let body: unknown;
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: mark({ status: "proposed", author_kind: "agent" }) })]),
    http.post("/api/assets/k-1/runtime-events/expected/confirm", async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(body).toEqual({ source: "falco", rule: "Terminal shell in container", revision: REV }));
});

const proposed = (over: Record<string, unknown> = {}) =>
  mark({ status: "proposed", author_kind: "agent", set_by: "mcp:a@b.example", expires_at: ahead(10), ...over });

test("a suggestion offers Edit and mark expected to admins only", async () => {
  const rows = [seen({ expected: proposed() })];
  server.use(meHandler("viewer"), eventsWith(rows));
  const view = renderEvents();
  await screen.findByText(/^Suggested as expected by an agent/);
  expect(screen.queryByRole("button", { name: "Edit and mark expected" })).not.toBeInTheDocument();
  view.unmount();

  server.use(meHandler("admin"), eventsWith(rows));
  renderEvents();
  expect(await screen.findByRole("button", { name: "Edit and mark expected" })).toBeInTheDocument();
});

test("no Edit and mark expected on a card without a suggestion", async () => {
  server.use(meHandler("admin"), eventsWith([seen(), second({ expected: mark() })]));
  renderEvents();
  await screen.findByText(/^Expected until /);
  expect(screen.queryByRole("button", { name: "Edit and mark expected" })).not.toBeInTheDocument();
});

test("Edit and mark expected opens the form with the agent's reason and expiry and saves the person's words", async () => {
  let body: Record<string, string> = {};
  const expires = ahead(10);
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: proposed({ expires_at: expires }) })]),
    http.put("/api/assets/k-1/runtime-events/expected", async ({ request }) => {
      body = (await request.json()) as Record<string, string>;
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Edit and mark expected" }));
  const reason = screen.getByLabelText("why this is expected") as HTMLTextAreaElement;
  expect(reason.value).toBe("release job opens a shell");
  expect((screen.getByLabelText("expected expiry") as HTMLInputElement).value).toBe(expiryFromISO(expires));

  fireEvent.change(reason, { target: { value: "  our own reason  " } });
  fireEvent.change(screen.getByLabelText("expected expiry"), { target: { value: expiryAfterDays(45) } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));

  await waitFor(() => expect(body.reason).toBe("our own reason"));
  expect(body.source).toBe("falco");
  expect(body.rule).toBe("Terminal shell in container");
  const days = (new Date(body.expires_at).getTime() - Date.now()) / DAY;
  expect(days).toBeGreaterThan(44);
  expect(days).toBeLessThan(46.1);
});

test("a confirmed suggestion names who suggested and who confirmed", async () => {
  server.use(
    meHandler("viewer"),
    eventsWith([seen({ expected: mark({ author_kind: "agent", set_by: "mcp:a@b.example", confirmed_by: "boss@example.com" }) })]),
  );
  renderEvents();
  expect(
    await screen.findByText(
      /^Expected until .* — release job opens a shell · suggested by mcp:a@b\.example, confirmed by boss@example\.com$/,
    ),
  ).toBeInTheDocument();
});

test("an admin dismisses a suggestion with a DELETE carrying source, rule and revision", async () => {
  let query = "";
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: mark({ status: "proposed", author_kind: "agent" }) })]),
    http.delete("/api/assets/k-1/runtime-events/expected", ({ request }) => {
      query = new URL(request.url).search;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Dismiss" }));
  await waitFor(() => expect(query).toBe(`?source=falco&rule=Terminal%20shell%20in%20container&revision=${REV}`));
});

test("a lapsed mark is shown as history, is not expected, and can be marked again", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: mark({ expired: true, expires_at: ago(3 * DAY) }) }), second()]),
  );
  renderEvents();

  expect(await screen.findByText(/^Was marked expected until .*: release job opens a shell$/)).toBeInTheDocument();
  expect(screen.queryByText("Expected", { selector: "li span" })).not.toBeInTheDocument();
  expect(screen.queryByRole("separator")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Mark Terminal shell in container as expected" })).toBeInTheDocument();
  const titles = screen.getAllByText(/^(Terminal shell in container|Read sensitive file)$/);
  expect(titles[0]).toHaveTextContent("Terminal shell in container");
});

test("a viewer sees the state but no mark actions", async () => {
  server.use(meHandler("viewer"), eventsWith([seen({ expected: mark() }), second()]));
  renderEvents();

  expect(await screen.findByText(/^Expected until /)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /as expected/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Clear" })).not.toBeInTheDocument();
  expect(screen.getAllByRole("button", { name: /^Ask AI about / })).toHaveLength(2);
});

test("an admin marks a rule expected: the form checks the reason and sends reason and a 30-day expiry", async () => {
  let body: Record<string, string> = {};
  server.use(
    meHandler("admin"),
    eventsWith([seen()]),
    http.put("/api/assets/k-1/runtime-events/expected", async ({ request }) => {
      body = (await request.json()) as Record<string, string>;
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  const save = screen.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  expect(screen.getByText("0/500")).toBeInTheDocument();

  const reason = screen.getByLabelText("why this is expected");
  fireEvent.change(reason, { target: { value: "   " } });
  expect(save).toBeDisabled();
  fireEvent.change(reason, { target: { value: "x".repeat(501) } });
  expect(save).toBeDisabled();
  expect(screen.getByRole("alert")).toHaveTextContent("at most 500 characters");

  fireEvent.change(reason, { target: { value: "  release job opens a shell  " } });
  expect(save).toBeEnabled();
  fireEvent.click(save);

  await waitFor(() => expect(body.reason).toBe("release job opens a shell"));
  expect(body.source).toBe("falco");
  expect(body.rule).toBe("Terminal shell in container");
  const days = (new Date(body.expires_at).getTime() - Date.now()) / DAY;
  expect(days).toBeGreaterThan(29);
  expect(days).toBeLessThan(31.1);
  await waitFor(() => expect(screen.queryByLabelText("why this is expected")).not.toBeInTheDocument());
});

test("a mark without an expiry in range cannot be saved", async () => {
  server.use(meHandler("admin"), eventsWith([seen()]));
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  fireEvent.change(screen.getByLabelText("why this is expected"), { target: { value: "ok" } });
  expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  fireEvent.change(screen.getByLabelText("expected expiry"), { target: { value: "" } });
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
});

test("a refused save shows the server's message and keeps the form", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen()]),
    http.put("/api/assets/k-1/runtime-events/expected", () =>
      HttpResponse.json({ detail: "a person already marked this rule expected" }, { status: 409 }),
    ),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  fireEvent.change(screen.getByLabelText("why this is expected"), { target: { value: "ok" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));

  expect(await screen.findByRole("alert")).toHaveTextContent(/already marked/);
  expect(screen.getByLabelText("why this is expected")).toBeInTheDocument();
});

test("an admin clears a confirmed mark", async () => {
  let query = "";
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: mark() })]),
    http.delete("/api/assets/k-1/runtime-events/expected", ({ request }) => {
      query = new URL(request.url).search;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderEvents();

  expect(screen.queryByRole("button", { name: "Clear" })).not.toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Clear" }));
  await waitFor(() => expect(query).toBe(`?source=falco&rule=Terminal%20shell%20in%20container&revision=${REV}`));
});

test("a failed clear is shown", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: mark() })]),
    http.delete("/api/assets/k-1/runtime-events/expected", () => HttpResponse.json({ detail: "no" }, { status: 500 })),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Clear" }));
  expect(await screen.findByRole("alert")).toBeInTheDocument();
});

test("marks that could not be loaded say so, show no expected state, and offer no mark actions", async () => {
  server.use(meHandler("admin"), eventsWith([seen(), second()], false));
  renderEvents();

  expect(await screen.findByText(/Expected marks could not be loaded/)).toBeInTheDocument();
  expect(screen.queryByText("Expected", { selector: "li span" })).not.toBeInTheDocument();
  await screen.findAllByRole("button", { name: /^Ask AI about / });
  expect(screen.queryByRole("button", { name: /as expected/ })).not.toBeInTheDocument();
});

test("Ask AI hands the signal to the chat: a fixed question, the details in the context", async () => {
  const opened: { message?: string; context?: string }[] = [];
  const listener = (ev: Event) => opened.push((ev as CustomEvent).detail);
  window.addEventListener("graph:chat-open", listener);
  try {
    server.use(meHandler("viewer"), eventsWith([seen({ expected: mark() })]));
    renderWithClient(<RuntimeEvents assetId="k-1" assetName="checkout" />);

    fireEvent.click(await screen.findByRole("button", { name: "Ask AI about Terminal shell in container" }));
  } finally {
    window.removeEventListener("graph:chat-open", listener);
  }

  expect(opened).toHaveLength(1);
  expect(opened[0].message).toBe("Explain this runtime signal and tell me what to do next.");
  const ctx = opened[0].context ?? "";
  expect(ctx).toContain("workload checkout (asset id k-1)");
  expect(ctx).toContain("rule: Terminal shell in container");
  expect(ctx).toContain("sensor: falco");
  expect(ctx).toContain("severity: notice");
  expect(ctx).toContain("seen on 4 days in the last week");
  expect(ctx).toContain("sample command: sh -c <script>alert(1)</script>");
  expect(ctx).toContain("marked expected until");
  expect(ctx).toContain("release job opens a shell");
  expect(opened[0].message).not.toContain("shell was spawned");
  expect(ctx).not.toContain("A shell was spawned in a container");
});

const changedByAgent = proposed({ revision: "22222222-2222-4222-8222-222222222222", reason: "a different story", expires_at: ahead(29) });

test("a Confirm on a proposal that changed is refused: the new proposal shows with a review-again message", async () => {
  let reads = 0;
  server.use(
    meHandler("admin"),
    http.get("/api/assets/k-1/runtime-events", () => {
      reads++;
      return HttpResponse.json({
        asset_id: "k-1",
        mark_asset_id: "k-1",
        window_days: 7,
        events: [seen({ expected: reads === 1 ? proposed() : changedByAgent })],
        has_more: false,
        expectations_known: true,
      });
    }),
    http.post("/api/assets/k-1/runtime-events/expected/confirm", () =>
      HttpResponse.json({ detail: "this mark changed since you read it" }, { status: 409 }),
    ),
  );
  renderEvents();

  expect(await screen.findByText(/release job opens a shell/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));

  expect(await screen.findByText("This suggestion changed, review it again.")).toBeInTheDocument();
  expect(await screen.findByText(/a different story/)).toBeInTheDocument();
  expect(screen.queryByText("Expected", { selector: "li span" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Confirm" })).toBeEnabled();
});

test("a Dismiss on a mark that changed is refused the same way", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: proposed() })]),
    http.delete("/api/assets/k-1/runtime-events/expected", () =>
      HttpResponse.json({ detail: "changed" }, { status: 409 }),
    ),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Dismiss" }));
  expect(await screen.findByText("This suggestion changed, review it again.")).toBeInTheDocument();
});

test("a pod page: actions on a mark its workload holds go to the workload, not the pod", async () => {
  const inherited = proposed({ asset_id: WORKLOAD });
  const hits: string[] = [];
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: inherited })], true, WORKLOAD),
    http.post(`${WORKLOAD_PATH}/confirm`, async ({ request }) => {
      hits.push(`confirm ${new URL(request.url).pathname}`);
      return HttpResponse.json({});
    }),
    http.delete(WORKLOAD_PATH, ({ request }) => {
      hits.push(`delete ${new URL(request.url).pathname}`);
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(hits).toEqual([`confirm ${WORKLOAD_PATH}/confirm`]));
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  await waitFor(() => expect(hits).toHaveLength(2));
  expect(hits[1]).toBe(`delete ${WORKLOAD_PATH}`);
});

test("a pod page: editing a mark its workload holds saves it on the workload", async () => {
  let path = "";
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: proposed({ asset_id: WORKLOAD }) })], true, WORKLOAD),
    http.put(WORKLOAD_PATH, ({ request }) => {
      path = new URL(request.url).pathname;
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Edit and mark expected" }));
  fireEvent.click(await screen.findByRole("button", { name: "Save" }));
  await waitFor(() => expect(path).toBe(WORKLOAD_PATH));
});

test("a pod page: a new mark is set on the owner workload, and the form says so", async () => {
  let path = "";
  server.use(
    meHandler("admin"),
    eventsWith([seen()], true, WORKLOAD),
    http.put(WORKLOAD_PATH, ({ request }) => {
      path = new URL(request.url).pathname;
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  expect(screen.getByText(/This applies to the workload prod\/deployment\/shop\/web, so it covers all its pods/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("why this is expected"), { target: { value: "ok" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(path).toBe(WORKLOAD_PATH));
});

test("a bare pod, or any asset without an owner, takes its own marks and says nothing about a workload", async () => {
  let path = "";
  server.use(
    meHandler("admin"),
    eventsWith([seen()]),
    http.put("/api/assets/k-1/runtime-events/expected", ({ request }) => {
      path = new URL(request.url).pathname;
      return HttpResponse.json({});
    }),
  );
  renderEvents();

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  expect(screen.queryByText(/This applies to the workload/)).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("why this is expected"), { target: { value: "ok" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(path).toBe("/api/assets/k-1/runtime-events/expected"));
});

test("an agent's suggestion that expired unconfirmed is not shown as expected history and shows no reason", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen({ expected: proposed({ expired: true, expires_at: ago(2 * DAY), reason: "AGENT REASON" }) })]),
  );
  renderEvents();

  expect(await screen.findByText(/^An unconfirmed suggestion expired on /)).toBeInTheDocument();
  expect(screen.queryByText(/Was marked expected/)).not.toBeInTheDocument();
  expect(screen.queryByText(/AGENT REASON/)).not.toBeInTheDocument();
  expect(screen.queryByRole("separator")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Mark Terminal shell in container as expected" })).toBeInTheDocument();
});

test("a mark that expires while the page is open stops reading as expected", async () => {
  server.use(
    meHandler("viewer"),
    eventsWith([seen({ expected: mark({ expires_at: new Date(Date.now() + 700).toISOString(), expired: false }) }), second()]),
  );
  renderEvents();

  expect(await screen.findByRole("separator")).toHaveTextContent("Expected (1)");
  expect(await screen.findByText(/^Was marked expected until /, undefined, { timeout: 3000 })).toBeInTheDocument();
  expect(screen.queryByRole("separator")).not.toBeInTheDocument();
  expect(screen.queryByText("Expected", { selector: "li span" })).not.toBeInTheDocument();
});

test("a draft mark does not carry over to another asset with the same rule", async () => {
  server.use(
    meHandler("admin"),
    eventsWith([seen()]),
    http.get("/api/assets/k-2/runtime-events", () =>
      HttpResponse.json({ asset_id: "k-2", mark_asset_id: "k-2", window_days: 7, events: [seen()], has_more: false, expectations_known: true }),
    ),
  );
  const client = testClient();
  const view = renderWithClient(<RuntimeEvents assetId="k-1" />, client);

  fireEvent.click(await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" }));
  fireEvent.change(screen.getByLabelText("why this is expected"), { target: { value: "A's draft" } });

  view.rerender(
    <QueryClientProvider client={client}>
      <RuntimeEvents assetId="k-2" />
    </QueryClientProvider>,
  );
  await screen.findByRole("button", { name: "Mark Terminal shell in container as expected" });
  expect(screen.queryByLabelText("why this is expected")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Mark Terminal shell in container as expected" }));
  expect((screen.getByLabelText("why this is expected") as HTMLTextAreaElement).value).toBe("");
});

test("a rule lowered mid-window is shown by its highest severity and Details names the latest", async () => {
  server.use(
    meHandler("viewer"),
    eventsWith([
      seen({ severity: "critical", latest_severity: "notice" }),
      second({ rule: "Plain", severity: "warning" }),
    ]),
  );
  renderEvents();

  const header = (await screen.findByText("2 rules")).parentElement as HTMLElement;
  expect(within(header).getByText("critical").nextSibling).toHaveTextContent("1");
  expect(within(header).queryByText("notice")).not.toBeInTheDocument();
  const card = screen.getAllByRole("listitem")[0];
  expect(within(card).getByText("critical")).toBeInTheDocument();
  fireEvent.click(within(card).getByRole("button", { name: "Details for Terminal shell in container" }));
  expect(within(card).getByText("critical (latest: notice)")).toBeInTheDocument();
  const plain = screen.getAllByRole("listitem")[1];
  fireEvent.click(within(plain).getByRole("button", { name: "Details for Plain" }));
  expect(within(plain).queryByText(/latest:/)).not.toBeInTheDocument();
});
