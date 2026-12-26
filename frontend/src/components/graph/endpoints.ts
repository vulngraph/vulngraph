import type { GraphViewEdge, GraphViewNode } from "../GraphView";
import { edgeType } from "./labels";

// sentinelEndpoint maps an edge whose endpoint the query didn't return (graph engine emits
// an empty id) to the well-known sentinel node it points at, so the edge can still
// render. Today only internet-exposure edges have an unreturned endpoint.
function sentinelEndpoint(label?: string): string {
  const l = (label ?? "").toLowerCase();
  return l === "exposedtointernet" || l === "exposed_to_internet" ? "internet" : "";
}

// resolveEndpoints is the node and edge set a graph result is drawn and
// tabled with: exposure edges with an empty endpoint go to the internet
// sentinel, edges still missing an endpoint (or looping) are dropped, and a
// placeholder node is added for each endpoint the result did not return. The
// result header counts this same set, so it never says one node fewer than
// the table lists. The internet placeholder carries the sentinel's own type,
// so its type reads the same before and after an expand returns the real node.
export function resolveEndpoints(
  rawNodes: GraphViewNode[],
  rawEdges: GraphViewEdge[],
): { nodes: GraphViewNode[]; edges: GraphViewEdge[] } {
  const edges = rawEdges
    .map((e) => {
      const label = e.label ? edgeType(e.label) : e.label;
      return { ...e, label, rel: e.rel ?? e.label, source: e.source || sentinelEndpoint(label), target: e.target || sentinelEndpoint(label) };
    })
    .filter((e) => e.source && e.target && e.source !== e.target);
  const present = new Set(rawNodes.map((n) => n.id));
  const extra: GraphViewNode[] = [];
  for (const e of edges) {
    for (const id of [e.source, e.target]) {
      if (id && !present.has(id)) {
        present.add(id);
        extra.push({ id, label: id === "internet" ? "Internet" : id, sub: id === "internet" ? "internet" : "", synthetic: true });
      }
    }
  }
  return { nodes: extra.length > 0 ? [...rawNodes, ...extra] : rawNodes, edges };
}
