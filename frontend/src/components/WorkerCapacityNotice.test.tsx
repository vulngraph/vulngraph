import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { GraphStatus } from "../lib/api";
import { WorkerCapacityNotice } from "./WorkerCapacityNotice";

const status: GraphStatus = {
  ready: true, state: "ready",
  worker_capacity: {
    state: "capacity_blocked", reason: "Increase worker memory",
    observed_at: "2026-01-01T00:00:00Z", memory_limit_bytes: 4096,
    memory_used_bytes: 3000, required_free_bytes: 2048, cpu_quota: 1,
    cpu_known: true, cpu_utilization: 0.5, sync_concurrency: 4, enrich_concurrency: 2, deferred: 3, waiting: 0,
  },
};
test("a serving graph still shows capacity-blocked freshness and operator guidance", () => {
  render(<WorkerCapacityNotice status={status} />);
  expect(screen.getByText("Graph refresh is waiting for memory")).toBeInTheDocument();
  expect(screen.getByText(/Increase worker memory/)).toBeInTheDocument();
  expect(screen.getByText(/can lag the latest observations/)).toBeInTheDocument();
});
test("unknown resource readings do not say idle or ready", () => {
  render(<WorkerCapacityNotice status={{ ...status, worker_capacity: { ...status.worker_capacity!, state: "unknown" } }} />);
  expect(screen.getByText("Worker capacity cannot be measured")).toBeInTheDocument();
});
test("missing capacity is not presented as a capacity measurement", () => {
  const { container } = render(<WorkerCapacityNotice status={{ ready: true, state: "ready" }} />);
  expect(container).toBeEmptyDOMElement();
});
test("a worker waiting for migrations names the operator action, not an unknown state", () => {
  render(<WorkerCapacityNotice status={{ ready: false, state: "waiting_for_migrations", pending_migrations: ["clickhouse 34<35"] }} />);
  expect(screen.getByText("The worker is waiting for database migrations")).toBeInTheDocument();
  expect(screen.getByText(/Run the migrate job/)).toBeInTheDocument();
  expect(screen.getByText(/clickhouse 34<35/)).toBeInTheDocument();
});
// Every slot in use at its configured cap is queueing: no banner, since
// nothing limits the work (the live "throttled" at 119 MB of 4 GB).
test("a busy worker raises no throttling banner", () => {
  const busy = { ...status.worker_capacity!, state: "busy" as const, reason: "every slot at the configured concurrency cap is in use", deferred: 0, waiting: 4 };
  const { container } = render(<WorkerCapacityNotice status={{ ...status, worker_capacity: busy }} />);
  expect(container).toBeEmptyDOMElement();
});
test("a throttled worker still raises the banner", () => {
  render(<WorkerCapacityNotice status={{ ...status, worker_capacity: { ...status.worker_capacity!, state: "throttled", reason: "CPU pressure" } }} />);
  expect(screen.getByText("Background updates are being throttled")).toBeInTheDocument();
});
