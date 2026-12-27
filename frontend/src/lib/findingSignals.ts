import schema from "../generated/graph-schema.json";
import { timeAgo } from "./format";
import { isPackageId } from "./locations";

// factorsAsOfLabel names when the score factors were recorded. Their details
// are a snapshot from then, while the risk story is read live, so a count in a
// factor may differ from the same count in the story; the label says which is
// which.
// detectionRows labels the finding's two detection times. detected_at is the
// latest evaluation of the check (re-stamped each time it runs again on a
// changed resource), so shown alone as "Detected" it read as newer than the
// scoring it followed. first_detected_at is when it was first found.
export function detectionRows(f: { detected_at: string; first_detected_at?: string }, format: (d: Date) => string): { label: string; value: string }[] {
  const last = format(new Date(f.detected_at));
  if (!f.first_detected_at) return [{ label: "Last evaluated", value: last }];
  const first = format(new Date(f.first_detected_at));
  return first === last
    ? [{ label: "First detected", value: first }]
    : [{ label: "First detected", value: first }, { label: "Last evaluated", value: last }];
}

export function factorsAsOfLabel(asOf: string | undefined): string {
  return asOf ? `as scored ${timeAgo(asOf)}` : "scored at an unrecorded time";
}

// Asset types the loader puts on a label of their own. The escalation query
// starts from (n:Asset), so for these it cannot find a path even when one
// exists, and its empty answer is no evidence.
const OWN_LABEL_TYPES = new Set(schema.nodes.flatMap((n) => (n.name === "Asset" ? [] : (n.asset_types ?? []))));

// IDENTITY_BEARING_TYPES are the Asset-labelled types an ExecutesAs or HasRole
// edge leaves from: the workloads correlate's executes_as rule reads
// (ExecutesAs.InterestedIn) and the instances its ec2_iam rule gives a role.
// Any other type (a container image, a security group, a bucket) has no such
// edge, so the escalation query's empty answer for it measures nothing.
const IDENTITY_BEARING_TYPES = new Set([
  "ec2_instance", "lambda_function", "gce_instance", "ecs_service", "ecs_task_definition", "cloud_function",
  "cloudrun_service", "azure_webapp", "azure_function", "azure_vm",
]);

// escalationAnswers reports whether "no assumable high-risk roles found" is an
// answer for this resource: the escalation query walks from an Asset-labelled
// workload through ExecutesAs/HasRole, so for a package, a repository, an
// identity, a resource that runs under no identity (a container image: its
// workloads do) or an unknown resource type its empty result says nothing.
export function escalationAnswers(resourceType: string | null | undefined, resourceId: string | null | undefined): boolean {
  if (!resourceType || !resourceId || isPackageId(resourceId)) return false;
  return !OWN_LABEL_TYPES.has(resourceType) && IDENTITY_BEARING_TYPES.has(resourceType);
}

export interface CanAssumeInput {
  can_assume?: string[];
  can_assume_roles?: number;
  can_assume_truncated?: boolean;
}

// canAssumeText is the blast card's role line: the distinct roles the walk's
// privilege edges reach (blast.can_assume_roles, counted over every edge),
// never the length of the capped "src -> dst" edge list, which repeats a role
// reached twice. null when the walk reaches none.
export function canAssumeText(b: CanAssumeInput, noun = "role"): string | null {
  const listed = b.can_assume ?? [];
  const roles = b.can_assume_roles ?? new Set(listed.map((e) => e.split(" -> ").pop())).size;
  if (roles === 0) return null;
  const capped = b.can_assume_truncated ? ` (${listed.length} of their grants listed)` : "";
  return `Can assume ${roles} ${noun}${roles !== 1 ? "s" : ""}${capped}`;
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
  // dependents is a floor (impact.dependents_lower_bound): "at least N".
  dependentsLowerBound?: boolean;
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
  if ((b.dependents ?? 0) > 0) inbound.push(`${b.dependentsLowerBound ? "at least " : ""}${b.dependents} dependent${b.dependents === 1 ? "" : "s"}`);
  if ((b.installs ?? 0) > 0) inbound.push(`installed in ${b.installs} image${b.installs === 1 ? "" : "s"}`);
  if (inbound.length > 0) {
    return { tone: "muted", text: `Nothing reachable from it, but not isolated: ${inbound.join(", ")}` };
  }
  if (b.dependentsKnown === false) {
    return { tone: "muted", text: "Nothing reachable from it; what depends on it is unknown" };
  }
  return { tone: "muted", text: "Isolated — no reachable assets" };
}

// regionRows are the region rows of a finding's affected resource. The
// resource's own region (provenance.region, from its asset) comes first: a
// regional detector reporting on a global resource (GuardDuty on an IAM role)
// stamps the finding with the region it detected in, which is not where the
// resource lives, so that region is shown as where it was detected.
export function regionRows(findingRegion?: string, resourceRegion?: string): { label: string; value: string }[] {
  const rows = [{ label: "Region", value: resourceRegion || findingRegion || "—" }];
  if (resourceRegion && findingRegion && findingRegion !== resourceRegion) {
    rows.push({ label: "Detected in", value: findingRegion });
  }
  return rows;
}

// identityRiskNote says where an identity with nothing reachable carries its
// risk. It names privilege-escalation findings only when the listed findings
// hold one, and says none is one only when every finding is listed. Unread
// findings (undefined) say nothing.
export function identityRiskNote(listed: { type?: string }[] | undefined, total: number): string {
  if (listed === undefined) return "";
  const privesc = listed.filter((f) => f.type === "ciem_privesc").length;
  if (privesc > 0) {
    return `Its privilege-escalation finding${privesc === 1 ? " is" : "s are"} listed above.`;
  }
  if (total === 0) return "It has no findings.";
  const findings = `${total} finding${total === 1 ? "" : "s"}`;
  return listed.length >= total
    ? `Its risk is expressed through its ${findings}, listed above; none is a privilege-escalation path.`
    : `Its risk is expressed through its ${findings}, listed above.`;
}
