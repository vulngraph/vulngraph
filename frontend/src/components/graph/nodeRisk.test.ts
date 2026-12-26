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

  // max_score is omitted at 0, so an ElastiCache cluster measured at 0
  // findings drew "?" (not measured) in the graph table; a container image's
  // 0, whose package findings the graph does not roll in, is the unknown one.
  it("is a measured 0 or unknown by max_score_known", () => {
    expect(graphNodeRisk({ max_score_known: true })).toBe(0);
    expect(graphNodeRisk({ max_score_known: true, max_score: 40 })).toBe(40);
    expect(graphNodeRisk({})).toBeUndefined();
    expect(graphNodeRisk({ max_score: 40 })).toBeUndefined();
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
