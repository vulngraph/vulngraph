import type { GraphViewNode, GraphViewEdge } from "../GraphView";
import { SCORE_THRESHOLDS } from "../../lib/format";

// Attack-path storytelling, computed client-side from the rendered subgraph.
// We have no dedicated attack-paths endpoint, so we enumerate candidate chains
// here: shortest directed path from each internet-exposed entry to the nearest
// target (a high-risk node, one named "admin", or the identity a toxic-combination
// workload runs as),
// following the directed relationship edges. Pure — no React, no DOM — so it's unit-testable.

export type AttackHop = {
  id: string;
  label: string;
  sub?: string;
  via?: string; // edge type that leads INTO this hop (undefined for the entry)
};

export type AttackPath = {
  id: string;
  hops: AttackHop[]; // ordered: entry → … → target
  edgeKeys: Set<string>; // edge keys on the path, matching GraphView's `${src}->${dst}-${i}`
  severity: "critical" | "high" | "medium";
  targetRisk: number;
};

// hopCount is the number of moves on a path: its edges, not its nodes, the
// way internet_hops and "1–3 attacker hops" count elsewhere.
export function hopCount(p: AttackPath): number {
  return Math.max(p.hops.length - 1, 0);
}

// Edge types an attacker can traverse to move toward higher privilege / blast
// radius. Other edges (protected_by, applies_to…) don't advance an attack.
const TRAVERSABLE = new Set([
  "exposed_to_internet",
  "dns_points_to",
  "runs_in",
  "deploys_to",
  "executes_as",
  "has_role",
  "can_assume",
  "can_escalate",
  "can_escalate_to",
  "sg_allows_from",
]);

// toxicCombo marks a reachable workload that runs as an identity with a
// privilege-escalation path. The workload is where the attacker gets in, not
// where they are heading, so the target is the identity it runs as. For a pod
// that runs as a ServiceAccount which itself runs as a cloud role, the target is
// that role (the graph's two-hop pod → ServiceAccount → role step).
const RUNS_AS = new Set(["executes_as", "has_role"]);

// A target that can escalate is not where the attacker stops: the path goes
// on along its escalation edges to the role it escalates to, rather than
// ending at the first identity (internet → instance → role, one hop short of
// the admin role that role can become).
const ESCALATES = new Set(["can_escalate", "can_escalate_to"]);

function toxicIdentitiesOf(byId: Map<string, GraphViewNode>, edges: GraphViewEdge[]): Set<string> {
  const runsAs = new Map<string, string[]>();
  for (const e of edges) {
    if (!RUNS_AS.has(e.label ?? "")) continue;
    (runsAs.get(e.source) ?? runsAs.set(e.source, []).get(e.source)!).push(e.target);
  }
  const out = new Set<string>();
  for (const [src, dsts] of runsAs) {
    if (!byId.get(src)?.toxicCombo) continue;
    for (const d of dsts) {
      const onward = runsAs.get(d);
      if (onward?.length) onward.forEach((o) => out.add(o));
      else out.add(d);
    }
  }
  return out;
}

function isTarget(n: GraphViewNode | undefined, toxicIdentities: Set<string>): boolean {
  if (!n) return false;
  if (toxicIdentities.has(n.id)) return true;
  if ((n.risk ?? 0) >= SCORE_THRESHOLDS.page) return true;
  const s = `${n.label} ${n.sub ?? ""}`.toLowerCase();
  return s.includes("admin");
}

function isEntry(n: GraphViewNode, exposedSources: Set<string>): boolean {
  return n.id === "internet" || !!n.exposed || exposedSources.has(n.id);
}

// UNKNOWN_TARGET_RISK stands in for a node whose risk the result does not
// carry: unknown is never 0, so it never lowers a path's severity.
const UNKNOWN_TARGET_RISK = 80;

function riskOf(byId: Map<string, GraphViewNode>, id: string): number {
  return byId.get(id)?.risk ?? UNKNOWN_TARGET_RISK;
}

function severityFor(risk: number): AttackPath["severity"] {
  if (risk >= SCORE_THRESHOLDS.page) return "critical";
  if (risk >= SCORE_THRESHOLDS.high) return "high";
  return "medium";
}

// pathSummary names the hops a list row shows: where the path starts, the node
// it goes through first, and where it ends.
export function pathSummary(p: AttackPath): string[] {
  const { hops } = p;
  return hops.length > 2 ? [hops[0].label, hops[1].label, hops[hops.length - 1].label] : hops.map((h) => h.label);
}

// computeAttackPaths enumerates the shortest entry→target chain for each
// entry node, dedupes identical hop sequences, and returns them ordered by
// severity then brevity (shortest, scariest first). `hidden` nodes are excluded
// from traversal (break-the-chain) — but the original edge index is preserved
// in each edge key so highlight matching against the rendered edges still works.
export function computeAttackPaths(nodes: GraphViewNode[], edges: GraphViewEdge[], hidden?: Set<string>): AttackPath[] {
  if (nodes.length === 0 || edges.length === 0) return [];
  const isHidden = (id: string) => hidden != null && hidden.has(id);
  const byId = new Map(nodes.map((n) => [n.id, n]));

  // Nodes that are the source of an exposed_to_internet edge are entry points
  // even if their `exposed` flag isn't projected.
  const exposedSources = new Set<string>();
  for (const e of edges) if (e.label === "exposed_to_internet") exposedSources.add(e.source);

  const toxicIdentities = toxicIdentitiesOf(byId, edges);

  // Directed adjacency over traversable edges, carrying the edge key + type.
  const adj = new Map<string, { target: string; key: string; via: string }[]>();
  edges.forEach((e, i) => {
    if (!TRAVERSABLE.has(e.label ?? "")) return;
    if (!byId.has(e.source) || !byId.has(e.target)) return;
    if (isHidden(e.source) || isHidden(e.target)) return;
    const list = adj.get(e.source) ?? adj.set(e.source, []).get(e.source)!;
    list.push({ target: e.target, key: `${e.source}->${e.target}-${i}`, via: e.label ?? "" });
  });

  const entries = nodes.filter((n) => !isHidden(n.id) && isEntry(n, exposedSources));
  const seenSeq = new Set<string>();
  const paths: AttackPath[] = [];

  for (const entry of entries) {
    // BFS to the nearest target (a different node).
    const prev = new Map<string, { from: string; key: string; via: string }>();
    const queue = [entry.id];
    const seen = new Set([entry.id]);
    let hit: string | null = null;
    while (queue.length) {
      const cur = queue.shift()!;
      if (cur !== entry.id && isTarget(byId.get(cur), toxicIdentities)) {
        hit = cur;
        break;
      }
      for (const { target, key, via } of adj.get(cur) ?? []) {
        if (!seen.has(target)) {
          seen.add(target);
          prev.set(target, { from: cur, key, via });
          queue.push(target);
        }
      }
    }
    if (!hit) continue;
    let end: string = hit;

    // end is where the path stops: the target, then each role it escalates
    // to. A target continues along its escalation edges, never back onto a node
    // already on the path.
    const toxicHit = toxicIdentities.has(end);
    let pathRisk = riskOf(byId, end);
    const onPath = new Set([end]);
    for (let c = end; c !== entry.id; c = prev.get(c)!.from) onPath.add(prev.get(c)!.from);
    for (;;) {
      const step: { target: string; key: string; via: string } | undefined = (adj.get(end) ?? []).find((a) => ESCALATES.has(a.via) && !onPath.has(a.target));
      if (!step) break;
      prev.set(step.target, { from: end, key: step.key, via: step.via });
      onPath.add(step.target);
      end = step.target;
      pathRisk = Math.max(pathRisk, riskOf(byId, end));
    }

    // Rebuild the chain entry → end.
    const chain: { id: string; via?: string }[] = [{ id: end }];
    const edgeKeys = new Set<string>();
    let cur = end;
    while (cur !== entry.id) {
      const p = prev.get(cur)!;
      edgeKeys.add(p.key);
      chain[chain.length - 1].via = p.via;
      chain.push({ id: p.from });
      cur = p.from;
    }
    chain.reverse();

    // The chain starts where the attacker enters: the internet node the entry's
    // exposure edge points at, when the result includes it.
    const exposure = edges.findIndex(
      (e) => e.label === "exposed_to_internet" && e.source === entry.id && e.target !== entry.id && byId.has(e.target) && !isHidden(e.target),
    );

    const seqKey = chain.map((c) => c.id).join(">");
    if (seenSeq.has(seqKey)) continue;
    seenSeq.add(seqKey);

    const hops: AttackHop[] = chain.map((c) => {
      const n = byId.get(c.id);
      return { id: c.id, label: n?.label ?? c.id, sub: n?.sub, via: c.via };
    });
    if (exposure >= 0) {
      const e = edges[exposure];
      const n = byId.get(e.target);
      hops[0].via = "exposed_to_internet";
      hops.unshift({ id: e.target, label: n?.label ?? e.target, sub: n?.sub });
      edgeKeys.add(`${e.source}->${e.target}-${exposure}`);
    }
    const targetRisk = pathRisk;
    let severity = severityFor(targetRisk);
    // The combination is the point: a low-risk role a reachable workload runs as,
    // with a privilege-escalation path, is still at least high.
    if (toxicHit && severity === "medium") severity = "high";
    paths.push({ id: seqKey, hops, edgeKeys, severity, targetRisk });
  }

  const rank = { critical: 0, high: 1, medium: 2 };
  paths.sort((a, b) => rank[a.severity] - rank[b.severity] || a.hops.length - b.hops.length);
  return paths.slice(0, 25);
}
