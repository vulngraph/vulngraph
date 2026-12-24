import schema from "../generated/graph-schema.json";
import { timeAgo } from "./format";
import { isPackageId } from "./locations";

// factorsAsOfLabel names when the score factors were recorded. Their details
// are a snapshot from then, while the risk story is read live, so a count in a
// factor may differ from the same count in the story; the label says which is
// which.
export function factorsAsOfLabel(asOf: string | undefined): string {
  return asOf ? `as scored ${timeAgo(asOf)}` : "scored at an unrecorded time";
}

// Asset types the loader puts on a label of their own. The escalation query
// starts from (n:Asset), so for these it cannot find a path even when one
// exists, and its empty answer is no evidence.
const OWN_LABEL_TYPES = new Set(schema.nodes.flatMap((n) => (n.name === "Asset" ? [] : (n.asset_types ?? []))));

// escalationAnswers reports whether "no assumable high-risk roles found" is an
// answer for this resource: the escalation query walks from an Asset-labelled
// workload through ExecutesAs/HasRole, so for a package, a repository, an
// identity or an unknown resource type its empty result says nothing.
export function escalationAnswers(resourceType: string | null | undefined, resourceId: string | null | undefined): boolean {
  if (!resourceType || !resourceId || isPackageId(resourceId)) return false;
  return !OWN_LABEL_TYPES.has(resourceType);
}

export interface EmptyBlastInput {
  known?: boolean;
  // unmeasuredReason is the API's blast.unmeasured_reason: why the graph
  // cannot walk this resource's type at all.
  unmeasuredReason?: string;
  // lowerBoundReason is the API's blast.lower_bound_reason: the walk holds an
  // AWS identity whose grants are not all modelled, so its zero is a floor.
  lowerBoundReason?: string;
  dependents?: number;
  dependentsKnown?: boolean;
  installs?: number;
}

// emptyBlastText is what the detail card says about a blast radius of zero.
// "Isolated" is a claim that nothing connects to the resource, so it needs a
// measured walk AND no inbound evidence: a dependent, an install location, or
// an unread dependents set all rule it out.
export function emptyBlastText(b: EmptyBlastInput): { tone: "amber" | "muted"; text: string } {
  if (b.known !== true) {
    return { tone: "amber", text: b.unmeasuredReason ? `Blast radius unmeasured: ${b.unmeasuredReason}` : "Blast radius unmeasured" };
  }
  if (b.lowerBoundReason) {
    return { tone: "amber", text: `Nothing modelled is reachable from it, but that is a lower bound: ${b.lowerBoundReason}` };
  }
  const inbound: string[] = [];
  if ((b.dependents ?? 0) > 0) inbound.push(`${b.dependents} dependent${b.dependents === 1 ? "" : "s"}`);
  if ((b.installs ?? 0) > 0) inbound.push(`installed in ${b.installs} image${b.installs === 1 ? "" : "s"}`);
  if (inbound.length > 0) {
    return { tone: "muted", text: `Nothing reachable from it, but not isolated: ${inbound.join(", ")}` };
  }
  if (b.dependentsKnown === false) {
    return { tone: "muted", text: "Nothing reachable from it; what depends on it is unknown" };
  }
  return { tone: "muted", text: "Isolated — no reachable assets" };
}
