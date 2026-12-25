import type { FindingCluster } from "./api";

// findingsListSearch is the Findings search for a deep link that names what to
// show. It always opens the All view: the Urgent and Quick wins tabs
// are pre-filtered worklists, so a link landing on one could hide the very
// finding it was clicked from.
export function findingsListSearch(filters: Record<string, string | boolean>): Record<string, string> {
  return { ...filters, view: "all" } as Record<string, string>;
}

// MAX_LINK_FINDING_IDS is the server's ?ids= bound (finding.MaxFindingIDs).
export const MAX_LINK_FINDING_IDS = 500;

// clusterFindingsSearch opens exactly the findings a queue cluster counts. A
// check-id text search also matched other sources' findings of the same CVE,
// so a "12 findings" card opened 27. Only a cluster beyond the id bound falls
// back to its exact check.
export function clusterFindingsSearch(c: { finding_ids: string[]; check_id?: string }): Record<string, string> {
  if (c.finding_ids.length > 0 && c.finding_ids.length <= MAX_LINK_FINDING_IDS) {
    return findingsListSearch({ ids: c.finding_ids.join(",") });
  }
  return findingsListSearch(c.check_id ? { checks: c.check_id } : {});
}

// clusterFixText is what a grouped row says about its fix. The cluster carries
// a remediation only when every instance shares it; when they differ no one
// instance's fix stands for the group.
export function clusterFixText(c: Pick<FindingCluster, "remediation" | "remediation_differs">): string | undefined {
  if (c.remediation_differs) return "fixes differ per instance — open the instances to see each";
  return c.remediation || undefined;
}
