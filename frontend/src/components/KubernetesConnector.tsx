import type { Connector, KubernetesTestReport } from "../lib/api";
import { useTestKubernetesConnector } from "../lib/queries";
import { Button, ErrorNote, StatusDot } from "./ui";

// The names of the eks connection test's steps (connector.ConnectionCheck).
const STEP_LABEL: Record<string, string> = {
  config: "Connector config",
  aws_identity: "AWS identity",
  describe_cluster: "eks:DescribeCluster",
  cluster_identity: "API server TLS and identity",
  list_namespaces: "List namespaces",
};

// KubernetesAccessGuide is the setup an eks-mode connector needs before its
// first sync, in brief; docs/connecting.md has the exact commands.
export function KubernetesAccessGuide() {
  return (
    <div className="rounded border border-border-subtle px-2.5 py-2 text-[11px] text-text-2" data-testid="eks-guide">
      <p>Vulngraph reads the cluster with its own AWS identity (or role_arn assumed from it). Nothing is stored. Before the first sync:</p>
      <ol className="ml-4 mt-1 list-decimal space-y-0.5">
        <li>Grant that role <code>eks:DescribeCluster</code> on the cluster.</li>
        <li>
          Create an EKS access entry for the role with the Kubernetes group <code>vulngraph-collector</code>, and apply{" "}
          <code>deploy/kubernetes/eks-remote-collector-rbac.yaml</code> to the cluster.
        </li>
        <li>
          Let Vulngraph reach the API endpoint: a public endpoint that admits its egress address, or a private one routable from its
          network, with the VPC CIDR in endpoint_allow_cidrs.
        </li>
      </ol>
      <p className="mt-1 text-text-3">After creating it, use Test connection on the connector card.</p>
    </div>
  );
}

// KubernetesTestPanel runs the connection test of a kubernetes connector. Only
// eks mode has one: an in-cluster connector's test is refused with a note.
export function KubernetesTestPanel({ connector }: { connector: Connector }) {
  const test = useTestKubernetesConnector();
  return (
    <div className="mt-3 space-y-2">
      <Button onClick={() => test.mutate(connector.id)} disabled={test.isPending} title="Live AWS and API server calls; eks mode only">
        {test.isPending ? "Testing…" : "Test connection"}
      </Button>
      {test.isError && <ErrorNote message={(test.error as Error).message} />}
      {test.data && <TestReport report={test.data} />}
    </div>
  );
}

function TestReport({ report }: { report: KubernetesTestReport }) {
  return (
    <div className="space-y-1 rounded border border-border-subtle p-2 text-[11px]" data-testid="eks-test-report">
      {report.checks.map((c) => (
        <div key={c.name}>
          <StatusDot tone={c.ok ? "ok" : "error"} label={STEP_LABEL[c.name] ?? c.name} />
          {c.detail && <p className={`ml-4 break-words ${c.ok ? "text-text-3" : "text-text-2"}`}>{c.detail}</p>}
        </div>
      ))}
    </div>
  );
}
