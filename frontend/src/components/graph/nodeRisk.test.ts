import { describe, expect, it } from "vitest";
import { assetNodeRisk, graphNodeRisk } from "./nodeRisk";
import { computeAttackPaths } from "./attackPaths";

describe("node risk", () => {
  // The asset page drew an unread rollup as risk 0, so the attack-path walk
  // read an unknown target as clean and its fallback never fired.
  it("is unknown when the asset's risk was not read", () => {
    expect(assetNodeRisk({ risk_known: false, max_score: 0 })).toBeUndefined();
    expect(assetNodeRisk({ risk_known: true, max_score: 0 })).toBe(0);
    expect(assetNodeRisk({ risk_known: true, max_score: 92 })).toBe(92);
  });

  it("is unknown when a graph node carries no max_score", () => {
    expect(graphNodeRisk({})).toBeUndefined();
    expect(graphNodeRisk({ max_score: 40 })).toBe(40);
  });

  it("an unread target keeps the attack path's fallback severity", () => {
    const nodes = [
      { id: "vm", label: "vm", exposed: true },
      { id: "admin", label: "admin", risk: assetNodeRisk({ risk_known: false, max_score: 0 }) },
    ];
    const [path] = computeAttackPaths(nodes, [{ source: "vm", target: "admin", label: "can_assume" }]);
    expect(path.targetRisk).toBe(80);
  });
});
