// A node's risk as the canvas and the attack-path panel read it. Unknown is
// undefined, never 0: the attack-path walk gives an unknown target its
// fallback risk, and a 0 would read as a measured clean asset and lower the
// path's severity.

// assetNodeRisk is an inventory asset's risk: its worst finding score when the
// rollup was read (risk_known), unknown otherwise.
export function assetNodeRisk(a: { risk_known?: boolean; max_score?: number }): number | undefined {
  return a.risk_known ? a.max_score : undefined;
}

// graphNodeRisk is a graph query node's risk: max_score when the result
// carries it, unknown when it does not. The graph result carries no
// "score known" flag yet, and max_score is sent even when the rollup was not
// read, so an unread node still reads as its 0 here; use the node's
// score_known once the graph result carries it.
export function graphNodeRisk(n: { max_score?: number }): number | undefined {
  return n.max_score;
}
