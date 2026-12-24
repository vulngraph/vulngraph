import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { TABLE_DEFAULT_MIN_NODES, defaultViewMode, useGraphViewMode } from "./viewMode";

const named = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `id-${i}`, label: `name-${i}` }));

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
});

test.each([
  ["a small named result shows its shape", named(5), "graph"],
  ["a result too large to label defaults to the table", named(TABLE_DEFAULT_MIN_NODES), "table"],
  ["a result whose nodes are mostly unnamed defaults to the table", [{ id: "a", label: "a" }, { id: "b", label: "b" }, { id: "c", label: "named" }], "table"],
  ["an empty result stays on the graph", [], "graph"],
] as const)("%s", (_name, nodes, want) => {
  expect(defaultViewMode([...nodes])).toBe(want);
});

test("the person's choice is remembered per page and wins over the default", () => {
  const { result } = renderHook(() => useGraphViewMode("identity", named(3)));
  expect(result.current[0]).toBe("graph");
  act(() => result.current[1]("table"));
  expect(result.current[0]).toBe("table");
  expect(window.localStorage.getItem("vg.graphView.identity")).toBe("table");

  expect(renderHook(() => useGraphViewMode("identity", named(3))).result.current[0]).toBe("table");
  expect(renderHook(() => useGraphViewMode("dspm", named(3))).result.current[0]).toBe("graph");
});

test("blocked storage falls back to the default and still switches", () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
  const { result } = renderHook(() => useGraphViewMode("identity", named(3)));
  expect(result.current[0]).toBe("graph");
  act(() => result.current[1]("table"));
  expect(result.current[0]).toBe("table");
});
