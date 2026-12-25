import type { FindingCluster } from "./api";

// findingsListSearch is the Findings search for a deep link that names what to
// show. It always opens the All view: the Urgent and Quick wins tabs
// are pre-filtered worklists, so a link landing on one could hide the very
// finding it was clicked from.
export function findingsListSearch(filters: Record<string, string | boolean>): Record<string, string> {
  return { ...filters, view: "all" } as Record<string, string>;
}

// clusterFindingsSearch opens a queue cluster's findings by its key: the
// server reads the cluster again (it may differ from the card when decisions
// changed since) whatever its size, so the URL stays short and never widens
// to a check search (a check-id text search also matched other sources'
// findings of the CVE).
export function clusterFindingsSearch(c: { cluster_key: string }): Record<string, string> {
  return findingsListSearch({ cluster: c.cluster_key });
}

// clusterFixText is what a grouped row says about its fix. The cluster carries
// a remediation only when every instance shares it; when they differ no one
// instance's fix stands for the group.
export function clusterFixText(c: Pick<FindingCluster, "remediation" | "remediation_differs">): string | undefined {
  if (c.remediation_differs) return "fixes differ per instance — open the instances to see each";
  return c.remediation || undefined;
}
