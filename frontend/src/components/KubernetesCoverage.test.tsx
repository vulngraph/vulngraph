import { fireEvent, screen } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp, renderWithClient } from "../test/render";
import type { KubernetesCoverageRow } from "../lib/api";
import { ClusterCoverageBanner, UncoveredClusters } from "./KubernetesCoverage";

// Placeholder identities: no real account or cluster.
const CLUSTER = "arn:aws:eks:eu-west-1:111111111111:cluster/example";
const GUIDANCE =
  "Connect a Kubernetes connector for this cluster: in remote mode (config.mode eks, docs/connecting.md#remote-eks-clusters), which reads it from outside, or in-cluster, with a Vulngraph worker inside the cluster and the read-only RBAC (docs/connecting.md#kubernetes).";

function row(over: Partial<KubernetesCoverageRow> = {}): KubernetesCoverageRow {
  return {
    cluster_id: CLUSTER, name: "example", type: "eks_cluster", account_id: "111111111111", region: "eu-west-1",
    covered: false, state: "no_connector", reason: "no Kubernetes connector for this cluster",
    detail: "no Kubernetes connector has listed a cluster with this cluster's identity", guidance: GUIDANCE,
    ...over,
  };
}

function serve(rows: KubernetesCoverageRow[], total = rows.length) {
  server.use(
    http.get("/api/assets/kubernetes-coverage", () =>
      HttpResponse.json({ clusters: rows, total, uncovered: rows.filter((r) => !r.covered).length, truncated: false }),
    ),
  );
}

test("an uncovered cluster's banner says its workloads were not read, why, and what to do", async () => {
  serve([row()]);
  renderWithClient(<ClusterCoverageBanner assetId={CLUSTER} assetType="eks_cluster" />);
  const note = await screen.findByRole("note");
  expect(note).toHaveTextContent("Workloads not read: no Kubernetes connector for this cluster");
  expect(note).toHaveTextContent("in-cluster reach is unknown, not 0");
  expect(note).toHaveTextContent("Connect a Kubernetes connector for this cluster");
  expect(note).toHaveTextContent("config.mode eks");
  for (const hash of ["remote-eks-clusters", "kubernetes"]) {
    const url = `https://docs.vulngraph.ai/connecting/#${hash}`;
    const link = screen.getByRole("link", { name: url });
    expect(link).toHaveAttribute("href", url);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  }
});

test("a failed listing and a disabled connector name their reason", async () => {
  serve([row({ state: "listing_failed", reason: "connector present but last listing failed or partial", detail: 'Kubernetes connector "prod-k8s": last sync error: forbidden', guidance: "Fix the sync" })]);
  renderWithClient(<ClusterCoverageBanner assetId={CLUSTER} assetType="eks_cluster" />);
  expect(await screen.findByRole("note")).toHaveTextContent("connector present but last listing failed or partial");
});

test("a covered cluster says which connector reads it, without a warning", async () => {
  serve([row({ covered: true, state: "covered", reason: undefined, guidance: undefined, detail: 'Kubernetes connector "prod-k8s" lists the cluster\'s workloads' })]);
  renderWithClient(<ClusterCoverageBanner assetId={CLUSTER} assetType="eks_cluster" />);
  const note = await screen.findByRole("note");
  expect(note).toHaveTextContent("Workloads read");
  expect(note).not.toHaveTextContent("not read");
});

test("an unreadable coverage is unknown, never covered", async () => {
  server.use(http.get("/api/assets/kubernetes-coverage", () => HttpResponse.json({ detail: "down" }, { status: 503 })));
  renderWithClient(<ClusterCoverageBanner assetId={CLUSTER} assetType="eks_cluster" />);
  expect(await screen.findByRole("note")).toHaveTextContent("is unknown");
});

test("a non-cluster asset shows no banner and reads nothing", () => {
  let called = false;
  server.use(http.get("/api/assets/kubernetes-coverage", () => { called = true; return HttpResponse.json({}); }));
  const { container } = renderWithClient(<ClusterCoverageBanner assetId="i-1" assetType="ec2_instance" />);
  expect(container).toBeEmptyDOMElement();
  expect(called).toBe(false);
});

test("the uncovered list counts and links each cluster with its reason and guidance", async () => {
  server.use(meHandler());
  server.use(
    http.get("/api/assets/kubernetes-coverage", ({ request }) => {
      expect(new URL(request.url).searchParams.get("uncovered")).toBe("true");
      return HttpResponse.json({ clusters: [row()], total: 3, uncovered: 1, truncated: false });
    }),
  );
  renderApp("/connectors");
  const list = await screen.findByRole("region", { name: "Clusters whose workloads are not read" });
  expect(list).toHaveTextContent("1 of 3 managed Kubernetes clusters have no workload inventory");
  expect(list).toHaveTextContent("no Kubernetes connector for this cluster");
  expect(list).toHaveTextContent("config.mode eks");
  expect(screen.getByRole("link", { name: "example" })).toHaveAttribute("href", `/investigate/assets/${encodeURIComponent(CLUSTER)}`);
});

test("the list renders nothing when every cluster is covered", async () => {
  serve([], 2);
  const { container } = renderWithClient(<UncoveredClusters />);
  await new Promise((r) => setTimeout(r, 20));
  expect(container).toBeEmptyDOMElement();
});

test("uncovered clusters banner is collapsible when defaultCollapsed is true", async () => {
  serve([row()], 3);
  server.use(meHandler());
  renderApp("/compliance");
  const region = await screen.findByRole("region", { name: "Clusters whose workloads are not read" });
  expect(region).toHaveTextContent("1 of 3 managed Kubernetes clusters have no workload inventory");
  // In collapsed state, cluster links and guidance are not yet displayed
  expect(screen.queryByRole("link", { name: "example" })).not.toBeInTheDocument();
  const expandBtn = screen.getByRole("button", { name: /Show clusters/i });
  expect(expandBtn).toHaveAttribute("aria-expanded", "false");

  // Clicking expand shows the full list and guidance
  fireEvent.click(expandBtn);
  expect(await screen.findByRole("link", { name: "example" })).toBeInTheDocument();
  expect(region).toHaveTextContent("config.mode eks");

  // Clicking collapse hides the details again
  const collapseBtn = screen.getByRole("button", { name: /Hide clusters/i });
  expect(collapseBtn).toHaveAttribute("aria-expanded", "true");
  fireEvent.click(collapseBtn);
  expect(screen.queryByRole("link", { name: "example" })).not.toBeInTheDocument();
});

// Sixteen EKS clusters share one guidance paragraph: it is said once, above
// the clusters it applies to, never once per cluster.
test("clusters sharing a reason and guidance list it once", async () => {
  const rows = Array.from({ length: 16 }, (_, i) => row({ cluster_id: `${CLUSTER}-${i}`, name: `example-${i}` }));
  rows.push(row({ cluster_id: "gke-1", name: "gke-1", type: "gke_cluster", reason: "connector present but last listing failed or partial", guidance: "Fix the sync" }));
  server.use(meHandler());
  serve(rows);
  renderApp("/connectors");
  const list = await screen.findByRole("region", { name: "Clusters whose workloads are not read" });
  expect(list.textContent?.split("config.mode eks").length).toBe(2);
  expect(list).toHaveTextContent("Fix the sync");
  for (const i of [0, 15]) expect(screen.getByRole("link", { name: `example-${i}` })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "gke-1" })).toBeInTheDocument();
});

test("collapsed coverage keeps caveats visible and preserves toggle focus", async () => {
  server.use(meHandler(), http.get("/api/assets/kubernetes-coverage", () =>
    HttpResponse.json({ clusters: [row()], total: 4, uncovered: 4, truncated: true }),
  ));
  renderApp("/compliance");
  const region = await screen.findByRole("region", { name: "Clusters whose workloads are not read" });
  expect(region).toHaveTextContent("unknown, not absent");
  expect(region).toHaveTextContent("the list is incomplete");
  const button = screen.getByRole("button", { name: /Show clusters/ });
  button.focus();
  fireEvent.click(button);
  expect(screen.getByRole("button", { name: /Hide clusters/ })).toBe(button);
  expect(button).toHaveFocus();
  fireEvent.click(button);
  expect(button).toHaveFocus();
  expect(region).toHaveTextContent("the list is incomplete");
});
