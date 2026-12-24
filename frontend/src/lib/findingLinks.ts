import type { FindingCluster } from "./api";

// findingsListSearch is the Findings search for a deep link that names what to
// show. It always opens the All view: the Must-fix class and Start here tabs
// are pre-filtered worklists, so a link landing on one could hide the very
// finding it was clicked from.
export function findingsListSearch(filters: Record<string, string | boolean>): Record<string, string> {
  return { ...filters, view: "all" } as Record<string, string>;
}

// clusterFixText is what a grouped row says about its fix. The cluster carries
// a remediation only when every instance shares it; when they differ no one
// instance's fix stands for the group.
export function clusterFixText(c: Pick<FindingCluster, "remediation" | "remediation_differs">): string | undefined {
  if (c.remediation_differs) return "fixes differ per instance — open the instances to see each";
  return c.remediation || undefined;
}
