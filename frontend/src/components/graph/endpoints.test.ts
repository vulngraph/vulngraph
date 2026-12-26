import { expect, test } from "vitest";
import { resolveEndpoints } from "./endpoints";

// The High-risk exposed result header said "10 nodes" over an 11-row table:
// the table had the internet sentinel each exposure edge points at, the
// header did not. Both count this set, and the placeholder carries the
// sentinel's own type, so it does not read "External" before an expand and
// "Internet" after it.
test("an exposure edge with no returned endpoint adds the internet node once, typed as the sentinel", () => {
  const { nodes, edges } = resolveEndpoints(
    [{ id: "fn-1", label: "fn-1" }, { id: "fn-2", label: "fn-2" }],
    [
      { source: "fn-1", target: "", label: "ExposedToInternet" },
      { source: "fn-2", target: "", label: "exposed_to_internet" },
      { source: "fn-1", target: "", label: "RunsAs" },
    ],
  );
  expect(nodes.map((n) => n.id)).toEqual(["fn-1", "fn-2", "internet"]);
  expect(nodes[2]).toMatchObject({ label: "Internet", sub: "internet", synthetic: true });
  expect(edges).toHaveLength(2);
});

test("a result with every endpoint returned is drawn as it came", () => {
  const raw = [{ id: "a", label: "a" }, { id: "b", label: "b" }];
  const { nodes, edges } = resolveEndpoints(raw, [{ source: "a", target: "b", label: "CanAssume" }, { source: "a", target: "a", label: "x" }]);
  expect(nodes).toBe(raw);
  expect(edges).toHaveLength(1);
});
