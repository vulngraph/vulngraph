package correlate

import (
	"iter"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

// irsaSubjectPrefix is the fixed prefix of an EKS IRSA trust subject. The full
// value is "system:serviceaccount:<namespace>:<serviceaccount>".
const irsaSubjectPrefix = "system:serviceaccount:"

// saIDInfix is the middle of a collected k8s_service_account asset ID. The
// collector builds them as "<cluster>/namespace/<ns>/serviceaccount/<name>"
// (collect/kubernetes/rbac.go), and only the cluster segment is unknown to an
// IAM trust policy — so the suffix after the cluster is the join key.
const saIDInfix = "/namespace/"

// IRSATrust links a Kubernetes ServiceAccount to the AWS IAM role it can assume
// through EKS IAM Roles for Service Accounts, closing the K8s→AWS half of the
// federated-identity graph. It is the mirror of GCPWorkloadIdentity (GKE
// Workload Identity, driven from the SA's annotation); IRSA has no annotation on
// the AWS side of the trust, so this rule is driven from the ROLE: each
// Federated principal of its trust statements is an OIDC provider ARN, matched
// against eks_cluster.metadata.oidc_provider_arn for the cluster that issues
// it, and that statement's sub condition holds
// "system:serviceaccount:<namespace>:<serviceaccount>".
//
// # Why this emits nothing for a cluster whose ServiceAccounts are not collected
//
// Synthesising the ServiceAccount node (the way the `internet` sentinel is
// synthesised) was considered and rejected: a collected SA's ID is prefixed by
// the k8s connector's operator-supplied cluster_name, which is NOT the EKS
// cluster name and appears nowhere in an IAM trust policy, so any ID minted
// from the AWS side would never match the real asset — a permanently dangling
// edge, worse than a missing one. It would also buy no reachability: the pods
// of a cluster whose ServiceAccounts are dark are dark in the same sweep, so a
// synthesised SA node would have no inbound edge while inflating inventory and
// corrupting the coverage signal that says the cluster is dark. Matching
// against collected assets instead makes this rule self-completing: the
// moment an EKS cluster's ServiceAccounts are collected under ANY
// cluster_name, the suffix join fires with no code change.
//
// # Why federated_access and not executes_as
//
// federated_access already carries this shape — GKE Workload Identity's
// SA→cloud-role edges land there via the K8sWorkload→IamRole reroute — so
// reusing it needs no new rel table or SchemaVersion bump.
//
// Reach is carried separately. Reach is a property of the edge TYPE, so
// making federated_access Reach would promote every github_repo→role edge
// with it. Instead the SA's eks.amazonaws.com/role-arn annotation is its
// exec_role, and the ExecutesAs rule turns that into a Reach executes_as edge
// (pod -[executes_as]-> SA -[executes_as]-> role); GCPWorkloadIdentity emits
// the same pair for GKE.
type IRSATrust struct{}

func (IRSATrust) Name() string { return "irsa_trust" }

func (IRSATrust) InterestedIn() []string {
	return []string{"iam_role", "k8s_service_account", "eks_cluster"}
}

func (r IRSATrust) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (IRSATrust) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		saBySuffix := serviceAccountsBySuffix(g.K8sServiceAccounts())
		if len(saBySuffix) == 0 {
			return
		}
		clusterByProvider := eksClusterNamesByProvider(g.EKSClusters())

		for _, role := range g.IAMRoles() {
			// federated_provider is only a hint that the role federates at all:
			// it holds the FIRST recognised provider, and a role trusted by two
			// clusters (blue/green), or by GitHub Actions and a cluster, names
			// the others only in its trust statements.
			if role.Metadata["federated_provider"] == "" {
				continue
			}
			linked := map[string]bool{}
			for _, grant := range irsaGrants(role) {
				cluster, isEKS := clusterByProvider[grant.provider]
				if !isEKS {
					continue
				}
				for _, m := range grant.serviceAccounts(g.K8sServiceAccounts(), saBySuffix, cluster) {
					if linked[m.sa.ID] {
						continue
					}
					linked[m.sa.ID] = true
					if !yield(irsaEdge(m.sa, role, m.subject)) {
						return
					}
				}
			}
		}
	}
}

// irsaEdge builds the SA → role federated_access edge for one trust subject,
// the full "system:serviceaccount:…" value or pattern that admitted the SA.
func irsaEdge(sa, role asset.Asset, sub string) asset.Edge {
	return asset.Edge{
		SrcID: sa.ID, SrcType: "k8s_service_account",
		DstID: role.ID, DstType: "iam_role",
		EdgeType: EdgeFederatedAccess,
		Properties: map[string]string{
			"origin":     edgeOrigin,
			"rule":       "irsa_trust",
			"trust_type": "eks_irsa",
			"subject":    sub,
			"provenance": "trust_policy",
		},
	}
}

// serviceAccountsMatching returns the collected ServiceAccounts of the issuing
// cluster whose "system:serviceaccount:<namespace>:<name>" matches a StringLike
// trust subject. The
// cluster is identified as in resolveServiceAccount: SAs whose ID prefix is
// the EKS cluster name win; failing that, the matches are used only if they
// all come from ONE collected cluster, since the same namespace/name in two
// clusters cannot be told apart from the trust policy alone.
func serviceAccountsMatching(sas []asset.Asset, cluster, pattern string) []asset.Asset {
	byCluster := map[string][]asset.Asset{}
	for _, sa := range sas {
		subject, ok := serviceAccountSubject(sa)
		if !ok || !ciem.WildcardMatch(pattern, irsaSubjectPrefix+subject) {
			continue
		}
		prefix := sa.ID[:strings.Index(sa.ID, saIDInfix)]
		byCluster[prefix] = append(byCluster[prefix], sa)
	}
	if m := byCluster[cluster]; cluster != "" && len(m) > 0 {
		return m
	}
	if len(byCluster) == 1 {
		for _, m := range byCluster {
			return m
		}
	}
	return nil
}

// serviceAccountsBySuffix indexes collected ServiceAccounts by the part of their
// ID an IAM trust policy can reconstruct — "namespace/<ns>/serviceaccount/<name>"
// — so the unknown cluster prefix does not block the join.
func serviceAccountsBySuffix(sas []asset.Asset) map[string][]asset.Asset {
	out := make(map[string][]asset.Asset, len(sas))
	for _, sa := range sas {
		if i := strings.Index(sa.ID, saIDInfix); i > 0 {
			suffix := sa.ID[i+1:]
			out[suffix] = append(out[suffix], sa)
		}
	}
	return out
}

// eksClusterNamesByProvider maps each collected EKS cluster's OIDC provider ARN
// (and raw issuer URL) to the cluster's name, so a role's federated_provider
// identifies the cluster by string equality.
func eksClusterNamesByProvider(clusters []asset.Asset) map[string]string {
	out := make(map[string]string, len(clusters)*2)
	for _, c := range clusters {
		for _, key := range []string{c.Metadata["oidc_provider_arn"], c.Metadata["oidc_issuer"]} {
			if key != "" {
				out[key] = c.Name
			}
		}
	}
	return out
}

// resolveServiceAccount picks the collected ServiceAccount a trust subject
// refers to. The cluster segment of an SA's ID is the k8s connector's
// cluster_name, which need not equal the EKS cluster name, so an exact prefix
// match is preferred but not required: a suffix unique across the whole
// inventory is unambiguous on its own. An ambiguous suffix (the same
// namespace/name in several collected clusters, none matching the EKS name)
// resolves to nothing — a wrong cross-cluster edge is a fabricated attack path.
func resolveServiceAccount(saBySuffix map[string][]asset.Asset, cluster, ns, name string) (asset.Asset, bool) {
	suffix := "namespace/" + ns + "/serviceaccount/" + name
	candidates := saBySuffix[suffix]
	if len(candidates) == 0 {
		return asset.Asset{}, false
	}
	if cluster != "" {
		want := cluster + "/" + suffix
		for _, sa := range candidates {
			if sa.ID == want {
				return sa, true
			}
		}
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}
	return asset.Asset{}, false
}

// irsaGrant is what one trust statement lets assume the role: the sub
// conditions a ServiceAccount's token must all satisfy, and the negated ones it
// must not match. Values are full "system:serviceaccount:<namespace>:<name>"
// subs or patterns.
//
// With no required condition the statement admits every service account in
// the issuing cluster: the cluster's issuer signs a token for each of them, and
// an aud check alone does not narrow that. Its negated sub conditions still
// keep their service accounts out.
type irsaGrant struct {
	provider string // the Federated principal the statement trusts
	required []subCondition
	excluded []subCondition
}

// irsaMatch is a ServiceAccount a grant admits and the sub value or pattern
// that admitted it.
type irsaMatch struct {
	sa      asset.Asset
	subject string
}

// admits reports whether the grant lets a full "system:serviceaccount:…" sub
// in. Exact: a ServiceAccount has one sub, so IAM's AND across the statement's
// conditions is evaluated directly.
func (g irsaGrant) admits(sub string) bool {
	for _, c := range g.required {
		if !c.matches(sub) {
			return false
		}
	}
	for _, c := range g.excluded {
		if c.matches(sub) {
			return false
		}
	}
	return true
}

// serviceAccounts returns the collected ServiceAccounts of the issuing cluster
// the grant admits. Candidates come from one required condition (a literal one
// when there is one, since it names its ServiceAccounts outright) and each is
// then held to the whole grant.
func (g irsaGrant) serviceAccounts(sas []asset.Asset, saBySuffix map[string][]asset.Asset, cluster string) []irsaMatch {
	driver := subCondition{values: []string{irsaSubjectPrefix + "*"}, like: true}
	if len(g.required) > 0 {
		driver = g.required[0]
		for _, c := range g.required {
			if !c.like {
				driver = c
				break
			}
		}
	}
	var out []irsaMatch
	for _, value := range driver.values {
		var candidates []asset.Asset
		if driver.like && strings.ContainsAny(value, "*?") {
			// A StringLike wildcard ("…:prod:*") trusts every SA it matches in
			// the issuing cluster — each of them really can assume the role.
			candidates = serviceAccountsMatching(sas, cluster, value)
		} else if rest, ok := strings.CutPrefix(value, irsaSubjectPrefix); ok {
			ns, name, ok := strings.Cut(rest, ":")
			if !ok || ns == "" || name == "" {
				continue
			}
			if sa, ok := resolveServiceAccount(saBySuffix, cluster, ns, name); ok {
				candidates = append(candidates, sa)
			}
		}
		for _, sa := range candidates {
			if subject, ok := serviceAccountSubject(sa); ok && g.admits(irsaSubjectPrefix+subject) {
				out = append(out, irsaMatch{sa: sa, subject: value})
			}
		}
	}
	return out
}

// irsaGrants returns one irsaGrant per Allow statement and federated provider
// of the role's trust policy. A grant's conditions belong to its own
// statement: attributing one statement's subjects to another statement's
// provider would invent a trust that does not exist.
func irsaGrants(role asset.Asset) []irsaGrant {
	var out []irsaGrant
	for _, pol := range trustPolicies(role) {
		if pol.Type != "trust" && pol.Type != "" {
			continue
		}
		for _, stmt := range trustStatements(pol.Document) {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			for _, provider := range federatedPrincipals(stmt.Principal) {
				grant := statementIRSAGrant(stmt)
				grant.provider = provider
				out = append(out, grant)
			}
		}
	}
	return out
}

func statementIRSAGrant(stmt trustStatement) irsaGrant {
	required, excluded := subConditions(stmt, func(string) bool { return true })
	return irsaGrant{required: required, excluded: excluded}
}

// serviceAccountSubject returns a collected ServiceAccount's
// "<namespace>:<name>", the form an IRSA sub carries after its prefix.
func serviceAccountSubject(sa asset.Asset) (string, bool) {
	i := strings.Index(sa.ID, saIDInfix)
	if i <= 0 {
		return "", false
	}
	ns, name, ok := strings.Cut(sa.ID[i+len(saIDInfix):], "/serviceaccount/")
	return ns + ":" + name, ok
}

// irsaVerdict is what a role's trust policy says about one ServiceAccount
// that claims the role by annotation.
type irsaVerdict int

const (
	// irsaUnverified: the claim could not be checked. The role's trust document
	// was not read, or it names the ServiceAccount but the issuing cluster could
	// not be tied to the one the ServiceAccount was collected from.
	irsaUnverified irsaVerdict = iota
	// irsaTrusted: IRSATrust links this ServiceAccount to the role.
	irsaTrusted
	// irsaNotTrusted: the trust document was read and no web-identity statement
	// admits the ServiceAccount's subject — AWS would refuse the assumption.
	irsaNotTrusted
)

// irsaVerifier answers, for an annotation claiming "this ServiceAccount runs as
// that role", whether the role's trust policy agrees. It holds the links
// IRSATrust derives so the verdict and the federated_access edge cannot
// disagree.
type irsaVerifier struct {
	linked map[string]bool // "<service account id>|<role id>"
}

func newIRSAVerifier(g Graph) irsaVerifier {
	v := irsaVerifier{linked: map[string]bool{}}
	for e := range (IRSATrust{}).Edges(g) {
		v.linked[e.SrcID+"|"+e.DstID] = true
	}
	return v
}

func (v irsaVerifier) verdict(saID string, role asset.Asset) irsaVerdict {
	if v.linked[saID+"|"+role.ID] {
		return irsaTrusted
	}
	subject, ok := serviceAccountSubject(asset.Asset{ID: saID})
	if !ok {
		return irsaUnverified
	}
	read := false
	for _, pol := range trustPolicies(role) {
		if pol.Type != "trust" && pol.Type != "" {
			continue
		}
		for _, stmt := range trustStatements(pol.Document) {
			read = true
			if strings.EqualFold(stmt.Effect, "Allow") && federatesKubernetes(stmt) && statementIRSAGrant(stmt).admits(irsaSubjectPrefix+subject) {
				return irsaUnverified
			}
		}
	}
	if !read {
		return irsaUnverified
	}
	return irsaNotTrusted
}

// federatesKubernetes reports whether a trust statement federates an OIDC
// provider that could be a cluster's ServiceAccount issuer: any OIDC provider
// other than GitHub Actions, since a self-managed cluster's issuer has no
// recognisable shape.
func federatesKubernetes(stmt trustStatement) bool {
	for _, f := range federatedPrincipals(stmt.Principal) {
		if ciem.FederationKind(f) == "oidc" && !strings.Contains(strings.ToLower(f), "actions.githubusercontent.com") {
			return true
		}
	}
	return false
}
