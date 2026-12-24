package asset

import "slices"

// Kind is the broad class an asset type belongs to on the Assets page. It
// answers "what is this": a deployed cloud or cluster resource, code, a piece
// of software, or an identity. It is derived from the type alone, so a filter
// on it is a filter on the type, the leading column of the assets sort key.
type Kind string

const (
	KindResource Kind = "resource"
	KindCode     Kind = "code"
	KindSoftware Kind = "software"
	KindIdentity Kind = "identity"
)

// Kinds lists every kind in page order, resources first: the deployed things
// are what the page leads with.
var Kinds = []Kind{KindResource, KindCode, KindSoftware, KindIdentity}

// KindTypes are the types of every kind except KindResource, which is every
// other type. A new type therefore lands among resources until it is listed
// here, which is where an unknown cloud type belongs.
var KindTypes = map[Kind][]string{
	KindCode:     {"github_repo", "github_workflow", "github_workflow_call"},
	KindSoftware: {"package", "container_image"},
	KindIdentity: {
		"iam_role", "iam_user", "iam_group", "iam_policy", "iam_instance_profile",
		"gcp_service_account", "service_account", "azure_service_principal", "azure_managed_identity",
		"k8s_service_account", "k8s_role", "k8s_cluster_role",
		"sso_group", "sso_permission_set", "identity",
		"github_app", "github_app_installation", "github_pat",
	},
}

// KindInfo is a kind with the one-line definition the page shows for it.
type KindInfo struct {
	Kind       Kind
	Label      string
	Definition string
}

// KindInfos defines each kind, in Kinds order.
var KindInfos = []KindInfo{
	{KindResource, "Cloud & infrastructure", "Deployed things in a cloud account or cluster: instances, functions, buckets, databases, load balancers, networks and Kubernetes workloads."},
	{KindCode, "Code", "Source repositories and their CI workflows."},
	{KindSoftware, "Software", "Software versions found installed: OS and language packages, and the container images that ship them. A package is one row for every place it is installed."},
	{KindIdentity, "Identities", "Who or what can act: IAM roles, users and groups, service accounts, SSO groups and permission sets, app installations and tokens."},
}

// KindOf returns the kind of an asset type.
func KindOf(assetType string) Kind {
	for _, k := range []Kind{KindCode, KindSoftware, KindIdentity} {
		if slices.Contains(KindTypes[k], assetType) {
			return k
		}
	}
	return KindResource
}

// ParseKind validates a kind name; ok is false for anything not in Kinds.
func ParseKind(s string) (Kind, bool) {
	k := Kind(s)
	return k, slices.Contains(Kinds, k)
}
