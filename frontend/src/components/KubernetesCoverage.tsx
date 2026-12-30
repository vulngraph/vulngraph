// Managed Kubernetes clusters (EKS, GKE, AKS, OKE) are inventoried by their
// cloud connector, but nothing reads inside one (workloads, pods, RBAC,
// images) unless a Kubernetes connector covers it. These views say so: a
// cluster nothing reads inside must never look covered. The server derives
// coverage (GET /api/assets/kubernetes-coverage); MCP get_asset_context and
// list_connectors return the same rows.
import { useState } from "react";
import { Link } from "@tanstack/react-router";
import type { KubernetesCoverageRow } from "../lib/api";
import { useKubernetesCoverage } from "../lib/queries";

export const MANAGED_CLUSTER_TYPES = ["eks_cluster", "gke_cluster", "azure_aks_cluster", "oci_oke_cluster"];

export function isManagedCluster(type: string | undefined): boolean {
  return !!type && MANAGED_CLUSTER_TYPES.includes(type);
}

const CLUSTER_KIND: Record<string, string> = {
  eks_cluster: "EKS",
  gke_cluster: "GKE",
  azure_aks_cluster: "AKS",
  oci_oke_cluster: "OKE",
};

const noteClass = "mb-3 rounded border border-amber/30 bg-amber/5 px-3 py-2 text-[11px] text-amber";

// ClusterCoverageBanner is the asset page's coverage statement for one
// managed cluster. Unread coverage says it is unknown, never covered.
export function ClusterCoverageBanner({ assetId, assetType }: { assetId: string; assetType: string }) {
  const managed = isManagedCluster(assetType);
  const q = useKubernetesCoverage({ clusterId: assetId, enabled: managed });
  if (!managed || q.isPending) return null;
  if (q.isError) {
    return (
      <div role="note" className={noteClass}>
        <span className="font-medium">Kubernetes coverage could not be read.</span> Whether a Kubernetes connector reads
        this cluster's workloads is unknown, so missing workloads, pods and images are not a clean result.
      </div>
    );
  }
  const row = (q.data?.clusters ?? []).find((c) => c.cluster_id === assetId);
  if (!row) return null;
  if (row.covered) {
    return (
      <p role="note" className="mb-3 text-[11px] text-text-3">
        Workloads read: {row.detail}.
      </p>
    );
  }
  return (
    <div role="note" className={noteClass}>
      <p>
        <span className="font-medium">Workloads not read: {row.reason}.</span> {row.detail}. Its workloads, pods, RBAC and
        images are absent because nothing read them, so this cluster is not covered and its in-cluster reach is unknown, not 0.
      </p>
      {row.guidance && <p className="mt-1 text-text-2">{row.guidance}</p>}
    </div>
  );
}

// UncoveredClusters lists the managed clusters no Kubernetes connector reads
// inside, for the Connectors and Posture pages. Nothing renders while every
// cluster is covered.
// groupByGuidance groups clusters by their reason and guidance, in the order
// each group first appears, so each paragraph is said once.
export function groupByGuidance(rows: KubernetesCoverageRow[]): { reason: string; guidance: string; rows: KubernetesCoverageRow[] }[] {
  const groups = new Map<string, { reason: string; guidance: string; rows: KubernetesCoverageRow[] }>();
  for (const r of rows) {
    const reason = r.reason ?? "";
    const guidance = r.guidance ?? "";
    const key = `${reason}\u0000${guidance}`;
    const g = groups.get(key) ?? { reason, guidance, rows: [] };
    g.rows.push(r);
    groups.set(key, g);
  }
  return [...groups.values()];
}

export function UncoveredClusters({ defaultCollapsed = false }: { defaultCollapsed?: boolean } = {}) {
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const q = useKubernetesCoverage({ uncovered: true });
  if (q.isPending) return null;
  if (q.isError) {
    return (
      <div role="note" className={noteClass}>
        <span className="font-medium">Kubernetes coverage could not be read.</span> Whether each EKS, GKE, AKS or OKE
        cluster's workloads are read is unknown.
      </div>
    );
  }
  const rows: KubernetesCoverageRow[] = q.data?.clusters ?? [];
  if (rows.length === 0) return null;

  if (collapsed) {
    return (
      <section aria-label="Clusters whose workloads are not read" className={noteClass}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="font-medium">
            {q.data.uncovered} of {q.data.total} managed Kubernetes {q.data.total === 1 ? "cluster has" : "clusters have"} no
            workload inventory —{" "}
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              className="font-medium underline hover:text-amber/80"
              aria-expanded={false}
            >
              Show clusters ▸
            </button>
          </p>
        </div>
      </section>
    );
  }

  return (
    <section aria-label="Clusters whose workloads are not read" className={noteClass}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <p className="font-medium">
          {q.data.uncovered} of {q.data.total} managed Kubernetes {q.data.total === 1 ? "cluster has" : "clusters have"} no
          workload inventory: no Kubernetes connector reads inside {q.data.uncovered === 1 ? "it" : "them"}, so their
          workloads, pods, RBAC and images are unknown, not absent.
        </p>
        <button
          type="button"
          onClick={() => setCollapsed(true)}
          className="shrink-0 text-[11px] font-medium underline hover:text-amber/80"
          aria-expanded={true}
        >
          Hide clusters ▾
        </button>
      </div>
      {/* Clusters sharing a reason and guidance are one group: the guidance is
          a paragraph, and the same one under each of sixteen EKS clusters
          buried the controls below it. */}
      {groupByGuidance(rows).map((g) => (
        <div key={`${g.reason}\u0000${g.guidance}`} className="mt-2">
          <p>
            {g.reason}. <span className="text-text-2">{g.guidance}</span>
          </p>
          <ul className="mt-1 flex flex-wrap gap-x-3 gap-y-1">
            {g.rows.map((r) => (
              <li key={r.cluster_id}>
                <Link to="/investigate/assets/$id" params={{ id: r.cluster_id }} className="font-medium underline">
                  {r.name || r.cluster_id}
                </Link>{" "}
                <span className="text-text-3">
                  {CLUSTER_KIND[r.type] ?? r.type}
                  {r.account_id ? ` · ${r.account_id}` : ""}
                  {r.region ? ` · ${r.region}` : ""}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {q.data.truncated && <p className="mt-1">More clusters exist than were read; the list is incomplete.</p>}
    </section>
  );
}
