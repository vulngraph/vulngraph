import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { GraphFreshness, graphFreshnessText } from "./GraphFreshness";
import { WorkerCapacityNotice } from "./WorkerCapacityNotice";

const twoHoursAgo = () => new Date(Date.now() - 2 * 3600_000).toISOString();

// The Graph page told users to "check its last build time" while no page
// showed it, so a 2h-old projection read as current.
test("a build behind its sweep cadence says so", () => {
  render(<GraphFreshness status={{ ready: true, state: "ready", last_built_at: twoHoursAgo(), stale_seconds: 7200, refresh_interval_seconds: 1800, behind: true }} />);
  const line = screen.getByText(/Graph built 2h ago: behind, it refreshes every 30m/);
  expect(line).toHaveClass("text-amber");
});

test("a current build shows its age only", () => {
  const f = graphFreshnessText({ ready: true, state: "ready", last_built_at: twoHoursAgo(), refresh_interval_seconds: 7200, behind: false });
  expect(f).toEqual({ text: "Graph built 2h ago", behind: false });
});

test("an unreported cadence is an unknown lag, not a current graph", () => {
  const f = graphFreshnessText({ ready: true, state: "ready", last_built_at: twoHoursAgo() });
  expect(f?.text).toMatch(/whether it is behind is unknown/);
  expect(f?.behind).toBe(false);
});

test("no build time shows nothing rather than a fresh age", () => {
  expect(graphFreshnessText({ ready: false, state: "not_ready" })).toBeUndefined();
});

test("the throttling notice shows the build age it used to send people to find", () => {
  render(<WorkerCapacityNotice status={{
    ready: true, state: "ready", last_built_at: twoHoursAgo(), refresh_interval_seconds: 1800, behind: true,
    worker_capacity: {
      state: "throttled", reason: "memory pressure", observed_at: "2026-01-01T00:00:00Z", memory_limit_bytes: 4096,
      memory_used_bytes: 3000, required_free_bytes: 0, cpu_quota: 1, cpu_known: true, cpu_utilization: 0.5,
      sync_concurrency: 4, enrich_concurrency: 2, deferred: 3, waiting: 0,
    },
  }} />);
  expect(screen.getByText(/Graph built 2h ago: behind/)).toBeInTheDocument();
  expect(screen.queryByText(/check its last build time/)).not.toBeInTheDocument();
});
