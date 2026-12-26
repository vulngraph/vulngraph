package connector

import (
	"context"
	"fmt"
	"regexp"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// KubernetesTester runs the live connection test of a kubernetes connector in
// eks mode (collect/kubernetes). cfg is the connector's decrypted config.
type KubernetesTester interface {
	TestEKS(ctx context.Context, cfg map[string]string) []ConnectionCheck
}

// WithKubernetesTester wires EKS connection tests.
func (s *Service) WithKubernetesTester(t KubernetesTester) *Service {
	s.k8s = t
	return s
}

// TestKubernetes runs an eks-mode kubernetes connector's connection test.
// Any other connector is ErrNoConnectionTest.
func (s *Service) TestKubernetes(ctx context.Context, id string) ([]ConnectionCheck, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("TestKubernetes: %w", err)
	}
	if c.Type != TypeKubernetes || c.Config[KubernetesKeyMode] != KubernetesModeEKS {
		return nil, fmt.Errorf("TestKubernetes: %w", ErrNoConnectionTest)
	}
	if s.k8s == nil {
		return nil, fmt.Errorf("TestKubernetes: %w", ErrNoKubernetesTester)
	}
	return s.k8s.TestEKS(ctx, c.Config), nil
}

// kubernetesCreateScope validates a new kubernetes connector's config and
// returns the inventory scope to reserve with it; "" for any other type.
func (s *Service) kubernetesCreateScope(ctx context.Context, typ Type, config map[string]string) (string, error) {
	if typ != TypeKubernetes {
		return "", nil
	}
	if err := validateKubernetesConfig(config); err != nil {
		return "", err
	}
	scope := KubernetesScope(config)
	if err := s.checkLegacyKubernetesScopes(ctx, "", scope); err != nil {
		return "", err
	}
	return scope, nil
}

var (
	// eksClusterNamePattern is EKS's own rule for a cluster name.
	eksClusterNamePattern = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)
	eksClusterARNPattern  = regexp.MustCompile(`^arn:aws[a-z-]*:eks:([a-z0-9-]+):\d{12}:cluster/([0-9A-Za-z][A-Za-z0-9_-]{0,99})$`)
)

// eksOnlyKeys configure the remote EKS read and mean nothing in-cluster, where
// one would most likely be a forgotten mode.
var eksOnlyKeys = []string{"region", "cluster_arn", "role_arn", "external_id", "endpoint_allow_cidrs"}

// validateKubernetesConfig refuses a kubernetes config the collector would
// reject on every sync.
func validateKubernetesConfig(cfg map[string]string) error {
	switch cfg[KubernetesKeyMode] {
	case "":
		for _, k := range eksOnlyKeys {
			if cfg[k] != "" {
				return fmt.Errorf("%w: %s applies only to mode %q", ErrInvalidConfig, k, KubernetesModeEKS)
			}
		}
		return nil
	case KubernetesModeEKS:
	default:
		return fmt.Errorf("%w: mode must be empty (in-cluster) or %q", ErrInvalidConfig, KubernetesModeEKS)
	}
	region, name := cfg["region"], cfg["cluster_name"]
	if !awsRegionPattern.MatchString(region) {
		return fmt.Errorf("%w: mode eks requires region, an AWS region name", ErrInvalidConfig)
	}
	if !eksClusterNamePattern.MatchString(name) {
		return fmt.Errorf("%w: mode eks requires cluster_name, the EKS cluster's name", ErrInvalidConfig)
	}
	if arn := cfg["cluster_arn"]; arn != "" {
		m := eksClusterARNPattern.FindStringSubmatch(arn)
		if m == nil || m[1] != region || m[2] != name {
			return fmt.Errorf("%w: cluster_arn must be the EKS cluster ARN of cluster_name in region", ErrInvalidConfig)
		}
	}
	if role := cfg["role_arn"]; role != "" && !roleARNPattern.MatchString(role) {
		return fmt.Errorf("%w: role_arn must be an IAM role ARN", ErrInvalidConfig)
	}
	if ext := cfg["external_id"]; ext != "" && (len(ext) < 2 || len(ext) > 1224 || !externalIDPattern.MatchString(ext)) {
		return fmt.Errorf("%w: external_id must be 2-1224 characters of [A-Za-z0-9+=,.@:/_-]", ErrInvalidConfig)
	}
	if _, err := safenet.ParseAllowPrefixes(cfg["endpoint_allow_cidrs"]); err != nil {
		return fmt.Errorf("%w: endpoint_allow_cidrs: %w", ErrInvalidConfig, err)
	}
	return nil
}

// KubernetesScope is the exact prefix used in Kubernetes asset IDs and pod
// enumeration proofs. An omitted or empty label has always meant in-cluster.
func KubernetesScope(config map[string]string) string {
	if scope := config["cluster_name"]; scope != "" {
		return scope
	}
	return "in-cluster"
}

// Legacy connector configs are encrypted, so their scopes cannot be assigned
// by SQL migration. Never pick an owner by which worker happens to start first.
func (s *Service) checkLegacyKubernetesScopes(ctx context.Context, id, scope string) error {
	rows, err := s.repo.UnclaimedKubernetes(ctx)
	if err != nil {
		return fmt.Errorf("list unclaimed Kubernetes inventory scopes: %w", err)
	}
	for i := range rows {
		if rows[i].ID == id {
			continue
		}
		if err := s.decryptInto(&rows[i]); err != nil {
			return fmt.Errorf("cannot verify Kubernetes scope of connector %s: %w", rows[i].ID, err)
		}
		if KubernetesScope(rows[i].Config) == scope {
			return fmt.Errorf("%w: %q is also configured on connector %s; configure distinct cluster_name values", ErrKubernetesScopeConflict, scope, rows[i].ID)
		}
	}
	return nil
}

// ReserveKubernetesInventory runs before collection, including streamed findings.
func (s *Service) ReserveKubernetesInventory(ctx context.Context, c Connector) error {
	scope := KubernetesScope(c.Config)
	if err := s.checkLegacyKubernetesScopes(ctx, c.ID, scope); err != nil {
		return err
	}
	return s.repo.ReserveKubernetesScope(ctx, c.ID, scope)
}

// VerifyKubernetesInventory pins a scope to the physical cluster discovered by
// the collector, including after the original connector has been deleted.
func (s *Service) VerifyKubernetesInventory(ctx context.Context, c Connector, scope, uid string) error {
	if expected := c.Config["kube_system_uid"]; expected != "" && expected != uid {
		return fmt.Errorf("%w: %q observed a different kube-system UID than configured; run this sync on the intended cluster", ErrKubernetesScopeConflict, scope)
	}
	if scope != KubernetesScope(c.Config) {
		return fmt.Errorf("%w: collected scope %q differs from configured cluster_name", ErrKubernetesScopeConflict, scope)
	}
	if uid == "" {
		return fmt.Errorf("%w: scope %q cannot verify the kube-system namespace UID; check namespace listing permissions", ErrKubernetesScopeConflict, scope)
	}
	return s.repo.VerifyKubernetesCluster(ctx, c.ID, scope, uid)
}

// KubernetesScopeStates returns every registered Kubernetes inventory scope
// with its owner's state. A scope whose owner row is missing reads as owned by
// no connector, never as a healthy one.
func (s *Service) KubernetesScopeStates(ctx context.Context) ([]KubernetesScopeState, error) {
	scopes, err := s.repo.KubernetesScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("KubernetesScopeStates: %w", err)
	}
	conns, err := s.List(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("KubernetesScopeStates: %w", err)
	}
	byID := make(map[string]Connector, len(conns))
	for _, c := range conns {
		byID[c.ID] = c
	}
	now := s.now()
	for i := range scopes {
		c, ok := byID[scopes[i].ConnectorID]
		if !ok || c.Type != TypeKubernetes {
			scopes[i].ConnectorID = ""
			continue
		}
		scopes[i].ConnectorName, scopes[i].Enabled = c.Name, c.Enabled
		scopes[i].Health, scopes[i].SyncError = c.Health(now), c.SyncError
	}
	return scopes, nil
}

// QuarantinedKubernetesPods returns historical IDs for a fresh absence check.
// Their old proof alone cannot authorize any action.
func (s *Service) QuarantinedKubernetesPods(ctx context.Context, id, scope string) ([]string, error) {
	return s.repo.QuarantinedKubernetesPods(ctx, id, scope)
}
