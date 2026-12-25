// A node's risk as the canvas and the attack-path panel read it. Unknown is
// undefined, never 0: the attack-path walk gives an unknown target its
// fallback risk, and a 0 would read as a measured clean asset and lower the
// path's severity.

// assetNodeRisk is an inventory asset's risk: its worst finding score when the
// rollup was read (risk_known), unknown otherwise.
export function assetNodeRisk(a: { risk_known?: boolean; max_score?: number }): number | undefined {
  return a.risk_known ? a.max_score : undefined;
}

// graphNodeRisk is a graph query node's risk: max_score when the node carries
// a measured one (max_score_known), unknown otherwise. max_score is omitted at
// 0, so only the flag tells a measured 0 from a label with no rollup or a
// container image, whose package findings the graph does not roll in.
export function graphNodeRisk(n: { max_score_known?: boolean; max_score?: number }): number | undefined {
  return n.max_score_known ? (n.max_score ?? 0) : undefined;
}
