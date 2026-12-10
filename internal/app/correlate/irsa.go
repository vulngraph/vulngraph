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
// "system:serviceaccount:<namespace>:<serviceaccount>". Only statements that
// cover sts:AssumeRoleWithWebIdentity grant, and a Deny on the token's sub
// takes its ServiceAccounts back out.
//
// # Which cluster's ServiceAccount
//
// The issuing cluster is pinned when its identity is known: a collected
// k8s_cluster whose own OIDC issuer equals the EKS cluster's is that cluster,
// and only its ServiceAccounts are linked. A ServiceAccount from a cluster
// whose issuer is known to be a different one is never linked. Only when no
// collected cluster states the issuer does the join fall back to the cluster
// name and then to a namespace/name suffix unique in the inventory; such an
// edge carries confidence "medium", because the cluster binding is inferred.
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
	return []string{"iam_role", "k8s_service_account", "eks_cluster", "k8s_cluster"}
}

func (r IRSATrust) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (IRSATrust) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		saBySuffix := serviceAccountsBySuffix(g.K8sServiceAccounts())
		if len(saBySuffix) == 0 {
			return
		}
		clusterByProvider := eksClusterBindings(g.EKSClusters(), g.K8sClusters())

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
					if !yield(irsaEdge(m.sa, role, m.subject, m.bound)) {
						return
					}
				}
			}
		}
	}
}

// irsaEdge builds the SA → role federated_access edge for one trust subject,
// the full "system:serviceaccount:…" value or pattern that admitted the SA.
// bound is false when the SA's cluster was inferred rather than tied to the
// issuer or the EKS cluster name.
func irsaEdge(sa, role asset.Asset, sub string, bound bool) asset.Edge {
	props := map[string]string{
		"origin":     edgeOrigin,
		"rule":       "irsa_trust",
		"trust_type": "eks_irsa",
		"subject":    sub,
		"provenance": "trust_policy",
	}
	if !bound {
		props["confidence"] = confidenceMedium
	}
	return asset.Edge{
		SrcID: sa.ID, SrcType: "k8s_service_account",
		DstID: role.ID, DstType: "iam_role",
		EdgeType:   EdgeFederatedAccess,
		Properties: props,
	}
}

// clusterBinding is what is known about the cluster a role's OIDC provider
// belongs to.
type clusterBinding struct {
	name   string // the EKS cluster name
	issuer string // its OIDC issuer, normalized
	// prefix is the collected Kubernetes cluster (the ServiceAccount ID
	// prefix) whose own issuer is this one; "" when none states it.
	prefix string
	// issuerByPrefix is every collected Kubernetes cluster's observed issuer.
	issuerByPrefix map[string]string
}

// allows reports whether a ServiceAccount collected under prefix may be the
// issuing cluster's: the pinned cluster when one is known, otherwise any
// cluster not known to have a different issuer.
func (b clusterBinding) allows(prefix string) bool {
	if b.prefix != "" {
		return prefix == b.prefix
	}
	issuer, known := b.issuerByPrefix[prefix]
	return !known || b.issuer == "" || issuer == b.issuer
}

// preferred is the cluster prefix an ambiguous suffix resolves to.
func (b clusterBinding) preferred() string {
	if b.prefix != "" {
		return b.prefix
	}
	return b.name
}

// bound reports whether a ServiceAccount under prefix is tied to the issuing
// cluster by its issuer or by the EKS cluster name, not by suffix alone.
func (b clusterBinding) bound(prefix string) bool {
	return prefix == b.preferred()
}

// normalizeIssuer compares an issuer URL and an OIDC provider ARN's host path
// alike.
func normalizeIssuer(issuer string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(issuer), "https://"), "/")
}

func saClusterPrefix(sa asset.Asset) string {
	if i := strings.Index(sa.ID, saIDInfix); i > 0 {
		return sa.ID[:i]
	}
	return ""
}

// serviceAccountsMatching returns the collected ServiceAccounts of the issuing
// cluster whose "system:serviceaccount:<namespace>:<name>" matches a StringLike
// trust subject. The
// cluster is identified as in resolveServiceAccount: SAs whose ID prefix is
// the EKS cluster name win; failing that, the matches are used only if they
// all come from ONE collected cluster, since the same namespace/name in two
// clusters cannot be told apart from the trust policy alone.
func serviceAccountsMatching(sas []asset.Asset, b clusterBinding, pattern string) []asset.Asset {
	cluster := b.preferred()
	byCluster := map[string][]asset.Asset{}
	for _, sa := range sas {
		subject, ok := serviceAccountSubject(sa)
		if !ok || !ciem.WildcardMatch(pattern, irsaSubjectPrefix+subject) || !b.allows(saClusterPrefix(sa)) {
			continue
		}
		prefix := saClusterPrefix(sa)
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

// eksClusterBindings maps each collected EKS cluster's OIDC provider ARN (and
// raw issuer URL) to its binding, so a role's Federated principal identifies
// the cluster by string equality. k8sClusters are the collected Kubernetes
// clusters; one whose oidc_issuer equals the EKS cluster's pins the binding.
func eksClusterBindings(clusters, k8sClusters []asset.Asset) map[string]clusterBinding {
	issuerByPrefix := map[string]string{}
	prefixByIssuer := map[string]string{}
	for _, c := range k8sClusters {
		prefix, ok := strings.CutSuffix(c.ID, "/cluster")
		issuer := normalizeIssuer(c.Metadata["oidc_issuer"])
		if !ok || issuer == "" {
			continue
		}
		issuerByPrefix[prefix] = issuer
		prefixByIssuer[issuer] = prefix
	}
	out := make(map[string]clusterBinding, len(clusters)*2)
	for _, c := range clusters {
		b := clusterBinding{name: c.Name, issuer: normalizeIssuer(c.Metadata["oidc_issuer"]), issuerByPrefix: issuerByPrefix}
		if b.issuer != "" {
			b.prefix = prefixByIssuer[b.issuer]
		}
		for _, key := range []string{c.Metadata["oidc_provider_arn"], c.Metadata["oidc_issuer"]} {
			if key != "" {
				out[key] = b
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
//
// Candidates from a cluster the binding rules out (b.allows) are dropped first.
func resolveServiceAccount(saBySuffix map[string][]asset.Asset, b clusterBinding, ns, name string) (asset.Asset, bool) {
	suffix := "namespace/" + ns + "/serviceaccount/" + name
	var candidates []asset.Asset
	for _, sa := range saBySuffix[suffix] {
		if b.allows(saClusterPrefix(sa)) {
			candidates = append(candidates, sa)
		}
	}
	if len(candidates) == 0 {
		return asset.Asset{}, false
	}
	cluster := b.preferred()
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
// must not match, and the document's Deny statements on the sub. Values are
// full "system:serviceaccount:<namespace>:<name>" subs or patterns.
//
// With no required condition the statement admits every service account in
// the issuing cluster: the cluster's issuer signs a token for each of them, and
// an aud check alone does not narrow that. Its negated sub conditions still
// keep their service accounts out.
type irsaGrant struct {
	provider string // the Federated principal the statement trusts
	required []subCondition
	excluded []subCondition
	denials  []webIdentityDenial
}

// irsaMatch is a ServiceAccount a grant admits, the sub value or pattern that
// admitted it, and whether its cluster is bound to the issuer (see
// clusterBinding.bound).
type irsaMatch struct {
	sa      asset.Asset
	subject string
	bound   bool
}

// denied reports whether a Deny in the grant's document removes sub.
func (g irsaGrant) denied(sub string) bool {
	for _, d := range g.denials {
		if d.denies(g.provider, sub) {
			return true
		}
	}
	return false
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
func (g irsaGrant) serviceAccounts(sas []asset.Asset, saBySuffix map[string][]asset.Asset, cluster clusterBinding) []irsaMatch {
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
			if subject, ok := serviceAccountSubject(sa); ok && g.admits(irsaSubjectPrefix+subject) && !g.denied(irsaSubjectPrefix+subject) {
				out = append(out, irsaMatch{sa: sa, subject: value, bound: cluster.bound(saClusterPrefix(sa))})
			}
		}
	}
	return out
}

// irsaGrants returns one irsaGrant per web-identity Allow statement and
// federated provider of the role's trust policy. A grant's conditions belong
// to its own statement: attributing one statement's subjects to another
// statement's provider would invent a trust that does not exist. Deny
// statements apply across the document.
func irsaGrants(role asset.Asset) []irsaGrant {
	var out []irsaGrant
	for _, pol := range trustPolicies(role) {
		if pol.Type != "trust" && pol.Type != "" {
			continue
		}
		statements := trustStatements(pol.Document)
		denials := webIdentityDenials(statements, anySubKey)
		for _, stmt := range statements {
			if !stmt.webIdentityAllow() {
				continue
			}
			for _, provider := range federatedPrincipals(stmt.Principal) {
				grant := statementIRSAGrant(stmt)
				grant.provider, grant.denials = provider, denials
				out = append(out, grant)
			}
		}
	}
	return out
}

func anySubKey(string) bool { return true }

func statementIRSAGrant(stmt trustStatement) irsaGrant {
	required, excluded := subConditions(stmt, anySubKey)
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
		read = read || len(trustStatements(pol.Document)) > 0
	}
	if !read {
		return irsaUnverified
	}
	sub := irsaSubjectPrefix + subject
	for _, grant := range irsaGrants(role) {
		if federatesKubernetes(grant.provider) && grant.admits(sub) && !grant.denied(sub) {
			return irsaUnverified
		}
	}
	return irsaNotTrusted
}

// federatesKubernetes reports whether a federated principal is an OIDC
// provider that could be a cluster's ServiceAccount issuer: any OIDC provider
// other than GitHub Actions, since a self-managed cluster's issuer has no
// recognisable shape.
func federatesKubernetes(provider string) bool {
	return ciem.FederationKind(provider) == "oidc" && !strings.Contains(strings.ToLower(provider), "actions.githubusercontent.com")
}
