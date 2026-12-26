package graphschema

// DependentEdgeTypes are the inbound edges that mean "something relies on this
// asset" and could break if it changed — the inverse of the attack blast radius:
// not "what can this reach if popped" but "what would break if a fix changed it".
// EdgesIntoTypes(resourceID, DependentEdgeTypes) is the one question, and the
// count of DISTINCT source assets it returns is the one answer.
//
// Declared here, not in a domain, because two domains ask it (enrich's
// safety_class worklist, respond's impact assessment fed to the remediation
// reasoner) and must not disagree — the layering rules forbid them importing
// each other, so a shared fact has to live under them. Same shape as
// IdentityAssetTypes, for the same reason.
//
// Each entry, with what it means when it points AT the judged resource:
//
//   - dns_points_to    a DNS record resolves here
//   - executes_as      a workload runs as this identity
//   - federated_access an external IdP federates into this identity
//   - can_assume       a principal assumes this role
//   - has_role         an instance profile grants it to a workload
//   - binds            a RoleBinding references this Role
//   - targets          a Service routes here — the Kubernetes analogue of
//     dns_points_to
//   - routes_to        a k8s ingress or an AWS load balancer forwards traffic
//     here (the LB to target hop)
//   - accesses_secret an iam_role or service account reads this secret; deleting
//     or rotating it breaks that workload
//   - depends_on / runs_package  the SBOM and image edges into a package
//   - runs_image / runs_container  a workload (ECS service, pod) runs this image
//     or container; the blast walk reaches those workloads along the same edges,
//     so leaving them out read "0 dependents" beside a radius that holds them
//   - protected_by / connected_via_sg  an instance, load balancer or other
//     member sits behind this security group; tightening its rules can cut
//     that member off
//
// Deliberately excluded: deploys_to (the deploying repo is the fix OWNER, not a
// runtime dependent), owns (account ownership, not dependency — counting it
// would make every AWS resource permanently "risky") and holds_image (a disk
// holding an image does not run it). See enrich/safety.go for
// the measured per-type evidence and for the resource types whose dependents
// count is not answerable at all.
var DependentEdgeTypes = []string{
	"dns_points_to", "executes_as", "federated_access",
	"can_assume", "has_role", "binds", "targets", "routes_to", "accesses_secret",
	"depends_on", "runs_package", "runs_image", "runs_container", "protected_by", "connected_via_sg",
}

// DependentTargetTypes are the asset types whose dependents the edges above
// model: for these, the count of inbound dependent edges is a measurement. Any
// other type has no producer emitting a dependent edge into it, so zero inbound
// edges says nothing about what relies on it — an S3 bucket read by an
// application, an IAM user whose access keys a service holds, an instance
// behind a load balancer target group. Its dependents are unknown, never 0.
//
// Grouped by the edge that lands on them (the producer named in each comment):
// a type is added here only together with the producer that makes its count
// complete. A type some dependents reach by an edge and others by none is a
// DependentFloorTypes entry instead. graphstore's
// TestDependentTypesMatchProducers pins both sets to the producer triples.
var DependentTargetTypes = []string{
	// dns_points_to: the Cloudflare tunnel collector, which reads every route
	// the tunnel's own account sends to it.
	"cloudflare_tunnel",
	// executes_as, can_assume, has_role, federated_access: the workload and
	// trust correlators.
	"iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity",
	"k8s_service_account",
	// binds: the Kubernetes RBAC collector.
	"k8s_role", "k8s_cluster_role", "k8s_role_binding", "k8s_cluster_role_binding",
	// targets (correlate k8s service selector) and routes_to (k8s ingress, ECS
	// load balancer wiring).
	"k8s_pod", "k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job",
	"k8s_service", "ecs_service",
	// accesses_secret: correlate.SecretAccess and the GCP secrets collector.
	"secretsmanager_secret", "ssm_parameter", "gcp_secret",
	// depends_on (SBOM) and runs_package (image and host inventories).
	"package",
}

// DependentFloorTypes are the asset types some of whose dependents carry an
// edge and others none: a positive count is a floor ("at least N"), and zero
// measured nothing, so it is unknown, never a known 0.
var DependentFloorTypes = []string{
	// protected_by comes only from the EC2, ELB and Azure VM collectors, and
	// connected_via_sg only from the member types correlate.SharedSecurityGroup
	// reads; a VPC endpoint, an EFS mount target or an EKS control-plane
	// interface in the group has no edge.
	"security_group",
	// dns_points_to (correlate.dnsPointsToTargetTypes) reaches a public address
	// only from a DNS zone the inventory holds. A record in an unconnected
	// account or DNS provider, a CloudFront or other CDN origin, a Global
	// Accelerator endpoint, a Kubernetes ingress hostname or a client holding
	// the address has no edge, so a DNS read of one private zone measured
	// nothing about the rest (DependentGap names them).
	"elastic_ip", "load_balancer", "gcp_forwarding_rule", "azure_public_ip",
	// dns_points_to resolves a record to these, but a load balancer target
	// group, an API gateway's integrations or an ingress's backends forwarding
	// to them have no edge.
	"ec2_instance", "gce_instance", "azure_vm", "k8s_ingress", "api_gateway", "dns_record",
	"acm_certificate", "gcp_ssl_certificate",
	// routes_to reaches a function from a load balancer's lambda target group
	// (correlate/lb_routing.go), but an API gateway, an event source mapping or
	// a bucket notification invoking it has no edge.
	"lambda_function",
	// runs_image and runs_container come from the ECS, Kubernetes and Cloud
	// Run collectors, but an image-packaged Lambda function or an EKS cluster
	// with no workload inventory runs an image with no edge.
	"container_image", "container",
}

// MaxDependentEdges bounds the dependents read: it returns at most this many
// edges plus one, and a read that returned more was cut, so its count is a
// floor. A security group in front of a large fleet would otherwise return
// every member on every finding read.
const MaxDependentEdges = 1000

var (
	dependentTargetTypeSet = sliceToSet(DependentTargetTypes)
	dependentFloorTypeSet  = sliceToSet(DependentFloorTypes)
)

// DependentsModelled reports whether the graph models everything that depends
// on an asset of this type, so a count of 0 is a measurement. See
// DependentTargetTypes.
func DependentsModelled(assetType string) bool { return dependentTargetTypeSet[assetType] }

// DependentsFloor reports whether the dependents the graph holds for an asset
// of this type are only some of them. See DependentFloorTypes.
func DependentsFloor(assetType string) bool { return dependentFloorTypeSet[assetType] }

// publicAddressTypes are the DependentFloorTypes reached from outside the
// estate: what points at them is mostly not inventoried.
var publicAddressTypes = sliceToSet([]string{"elastic_ip", "load_balancer", "gcp_forwarding_rule", "azure_public_ip"})

// DependentGap names, for a public address, what may point at it with no edge
// in the graph: the reason its dependents read unknown or "at least N". Empty
// for any other type.
func DependentGap(assetType string) string {
	if !publicAddressTypes[assetType] {
		return ""
	}
	return "DNS records outside the connected zones, CDN origins (CloudFront), Global Accelerator endpoints, Kubernetes ingress hostnames and clients holding the address carry no edge to it"
}
