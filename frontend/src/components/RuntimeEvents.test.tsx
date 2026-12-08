import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { RuntimeEvents, canReceiveRuntimeEvents } from "./RuntimeEvents";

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
  expect(screen.getByText(/web-7d9-abc · web · \/bin\/sh/)).toBeInTheDocument();
  expect(screen.getByText("tetragon")).toBeInTheDocument();
  expect(screen.getByText(/do not change scores/)).toBeInTheDocument();
});

test("shows the sample text as plain text, never as markup", async () => {
  server.use(meHandler("viewer"), events([falco]));
  const { container } = renderEvents();

  const block = await screen.findByText(/sh -c <script>alert\(1\)<\/script>/);
  expect(block.tagName).toBe("PRE");
  expect(block).toHaveTextContent("A shell was spawned in a container");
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

  expect(await screen.findByText(/Showing the 2 most recently seen rules\. More exist/)).toBeInTheDocument();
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
