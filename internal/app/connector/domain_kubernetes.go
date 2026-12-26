package connector

// KubernetesScopeState is one Kubernetes inventory scope (the cluster_name
// prefix of the cluster's asset IDs) as the registry holds it, beside the
// state of the connector that owns it. Every Kubernetes asset a cluster's
// sweep writes is keyed by its scope, so this is what says whether the
// inventory under a scope is still being read.
type KubernetesScopeState struct {
	Scope string
	// KubeSystemUID is the kube-system namespace UID a listing of this scope
	// verified; "" until one has.
	KubeSystemUID string
	// ConnectorID is the owning connector, "" once it was deleted (the scope
	// survives its connector, ON DELETE SET NULL). The fields below are then
	// zero.
	ConnectorID   string
	ConnectorName string
	Enabled       bool
	// Health is the owner's Health; SyncError its last sync error or
	// partial-sync note.
	Health    Health
	SyncError string
}
