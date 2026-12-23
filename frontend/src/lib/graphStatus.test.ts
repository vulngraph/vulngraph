import { describe, expect, it } from "vitest";
import type { GraphStatus } from "./api";
import { graphNotReadyNotice, graphStateLabel, graphUnbuiltNotice, reachMeasured } from "./graphStatus";

describe("graph status copy", () => {
  it.each<[GraphStatus | undefined, boolean, string]>([
    [{ ready: true, state: "ready" }, false, "graph ready"],
    [{ ready: false, state: "not_ready", node_count: 0 }, true, "graph not ready"],
    [{ ready: false, state: "not_configured" }, true, "graph engine not configured"],
    [{ ready: false, state: "unknown" }, true, "graph status unknown"],
    [undefined, false, "graph status unknown"],
  ])("%o → banner %s, label %s", (status, banner, label) => {
    expect(graphNotReadyNotice(status) !== null).toBe(banner);
    expect(graphStateLabel(status)).toBe(label);
  });

  it("words each not-ready state for what it is", () => {
    expect(graphNotReadyNotice({ ready: false, state: "not_ready" })).toMatch(/restores its saved snapshot/);
    expect(graphNotReadyNotice({ ready: false, state: "not_configured" })).toMatch(/No graph engine configured/);
    expect(graphNotReadyNotice({ ready: false, state: "unknown" })).toMatch(/state unknown/);
  });
});

describe("graphUnbuiltNotice", () => {
  const ready = (node_count?: number): GraphStatus => ({ ready: true, state: "ready", node_count });

  it.each<[string, GraphStatus | undefined, number | undefined, boolean]>([
    ["hollow graph beside a real inventory", ready(2), 4000, true],
    ["no nodes at all", ready(0), 100, true],
    ["real graph, small relative to inventory", ready(300), 4000, false],
    ["at the trivial threshold", ready(5), 4000, false],
    ["tiny inventory", ready(1), 10, false],
    ["inventory unread", ready(0), undefined, false],
    ["node count unread", ready(undefined), 4000, false],
    ["graph not ready (other banner owns this)", { ready: false, state: "not_ready", node_count: 0 }, 4000, false],
    ["status unread", undefined, 4000, false],
  ])("%s", (_name, status, assets, want) => {
    expect(graphUnbuiltNotice(status, assets) !== null).toBe(want);
  });
});

describe("reachMeasured", () => {
  it("is measured only when the graph is ready and the query succeeded", () => {
    expect(reachMeasured({ ready: true, state: "ready" }, true)).toBe(true);
    expect(reachMeasured({ ready: true, state: "ready" }, false)).toBe(false);
    expect(reachMeasured({ ready: false, state: "not_ready" }, true)).toBe(false);
    expect(reachMeasured(undefined, true)).toBe(false);
  });
});
