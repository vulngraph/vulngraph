package connector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	ChildKeyAWSConnectorID         = "aws_connector_id"
	ConfigKeyDiscoverEKS           = "discover_eks"
	ConfigKeyEKSEndpointAllowCIDRs = "eks_endpoint_allow_cidrs"
	AuditActionEKSDiscoveryChange  = "connector.eks_discovery_change"
)

type EKSDiscoveryState struct {
	Enabled    bool
	AllowCIDRs string
}

type DiscoveredEKSCluster struct{ ARN, Name, Region string }
type EKSReconcileResult struct {
	CreatedIDs     []string
	AlreadyCovered int
	Enabled        int
	Disabled       int
}

func validateEKSDiscoveryConfig(cfg map[string]string) error {
	switch cfg[ConfigKeyDiscoverEKS] {
	case "", "true", "false":
	default:
		return fmt.Errorf("%w: discover_eks must be true or false", ErrInvalidConfig)
	}
	if _, err := safenet.ParseAllowPrefixes(cfg[ConfigKeyEKSEndpointAllowCIDRs]); err != nil {
		return fmt.Errorf("%w: eks_endpoint_allow_cidrs: %w", ErrInvalidConfig, err)
	}
	return nil
}

// resolveEKSChild resolves the parent's role and hub credentials only in memory.
func (s *Service) resolveEKSChild(ctx context.Context, child map[string]string) (map[string]string, EnvironmentDeclaration, error) {
	if err := checkChildConfig(child); err != nil {
		return nil, EnvironmentDeclaration{}, err
	}
	if child[KubernetesKeyMode] != KubernetesModeEKS {
		return nil, EnvironmentDeclaration{}, fmt.Errorf("%w: managed child must use eks mode", ErrInvalidConfig)
	}
	parent, err := s.getStored(ctx, child[ChildKeyAWSConnectorID])
	if err != nil {
		return nil, EnvironmentDeclaration{}, fmt.Errorf("resolve EKS parent: %w", err)
	}
	if parent.Type != TypeAWS || !parent.Enabled {
		return nil, EnvironmentDeclaration{}, fmt.Errorf("resolve EKS parent: parent is not an enabled AWS connector")
	}
	if parent.Config[ChildKeyOrgConnectorID] != "" {
		parent.Config, parent.InheritedEnvironment, err = s.resolveChild(ctx, parent.Config)
		if err != nil {
			return nil, EnvironmentDeclaration{}, err
		}
	}
	out := maps.Clone(child)
	for _, key := range []string{"role_arn", "external_id", "hub_role_arn", "aws_access_key_id", "aws_secret_access_key", "aws_session_token"} {
		delete(out, key)
		if value := parent.Config[key]; value != "" {
			out[key] = value
		}
	}
	delete(out, "endpoint_allow_cidrs")
	if v := parent.Config[ConfigKeyEKSEndpointAllowCIDRs]; v != "" {
		out["endpoint_allow_cidrs"] = v
	}
	env := parent.Environment
	if env.Default == "" && len(env.Accounts) == 0 {
		env = parent.InheritedEnvironment
	}
	return out, env, nil
}

// EKSRetirementCovered requires a completed EKS listing for every managed
// child's region and account; an excluded, unreachable or repointed scope is
// never evidence that its cluster disappeared.
func (s *Service) EKSRetirementCovered(ctx context.Context, parentID string, regions map[string]string) (bool, error) {
	rows, err := s.repo.List(ctx, false)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if row.Type != TypeKubernetes {
			continue
		}
		if err := s.decryptInto(&row); err != nil {
			return false, err
		}
		if row.Config[ChildKeyAWSConnectorID] != parentID {
			continue
		}
		parts := strings.Split(row.Config["cluster_arn"], ":")
		if len(parts) < 6 || regions[row.Config["region"]] == "" || regions[row.Config["region"]] != parts[4] {
			return false, nil
		}
	}
	return true, nil
}

// ReconcileDiscoveredEKS never modifies another connector's Kubernetes scope.
// complete is true only for a full EKS listing covering all managed children.
func (s *Service) ReconcileDiscoveredEKS(ctx context.Context, awsConnectorID string, clusters []DiscoveredEKSCluster, complete bool) (EKSReconcileResult, error) {
	var result EKSReconcileResult
	parent, err := s.getStored(ctx, awsConnectorID)
	if err != nil {
		return result, err
	}
	if parent.Type != TypeAWS || !parent.Enabled || parent.Config[ConfigKeyDiscoverEKS] != "true" {
		return result, nil
	}
	rows, err := s.repo.List(ctx, false)
	if err != nil {
		return result, err
	}
	byScope := map[string]Connector{}
	var children []Connector
	for _, row := range rows {
		if row.Type != TypeKubernetes {
			continue
		}
		if err := s.decryptInto(&row); err != nil {
			return result, err
		}
		scope := KubernetesScope(row.Config)
		current, exists := byScope[scope]
		// A conflicting manual or other parent's connector takes precedence,
		// even if legacy rows happen to contain duplicate scopes.
		if !exists || current.Config[ChildKeyAWSConnectorID] == parent.ID && row.Config[ChildKeyAWSConnectorID] != parent.ID {
			byScope[scope] = row.Connector
		}
		if row.Config[ChildKeyAWSConnectorID] == parent.ID {
			children = append(children, row.Connector)
		}
	}
	seen := map[string]bool{}
	var errs []error
	for _, cluster := range clusters {
		cfg := map[string]string{KubernetesKeyMode: KubernetesModeEKS, "region": cluster.Region, "cluster_name": cluster.Name, "cluster_arn": cluster.ARN, ChildKeyAWSConnectorID: parent.ID}
		if cluster.ARN == "" || validateKubernetesConfig(cfg) != nil {
			complete = false
			errs = append(errs, fmt.Errorf("invalid discovered EKS cluster %q", cluster.Name))
			continue
		}
		seen[cluster.ARN] = true
		if existing, ok := byScope[KubernetesScope(cfg)]; ok {
			if existing.Config[ChildKeyAWSConnectorID] != parent.ID || existing.Config["cluster_arn"] != cluster.ARN {
				result.AlreadyCovered++
				continue
			}
			if !existing.Enabled {
				if err := s.repo.SetEnabled(ctx, existing.ID, true); err != nil {
					errs = append(errs, err)
				} else {
					result.Enabled++
				}
			}
			continue
		}
		if err := checkChildConfig(cfg); err != nil {
			errs = append(errs, err)
			continue
		}
		scope, err := s.kubernetesCreateScope(ctx, TypeKubernetes, cfg)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		created, err := s.repo.Create(ctx, Connector{Type: TypeKubernetes, Name: parent.Name + "/" + cluster.Name, Enabled: true, inventoryScope: scope}, func(id string) ([]byte, error) { return s.encryptConfig(id, cfg) })
		if err != nil {
			errs = append(errs, err)
			continue
		}
		result.CreatedIDs = append(result.CreatedIDs, created.ID)
		byScope[scope] = Connector{ID: created.ID, Type: TypeKubernetes, Enabled: true, Config: cfg}
		if _, err := s.repo.SetEnvironment(ctx, created.ID, parent.Environment); err != nil {
			errs = append(errs, err)
		}
	}
	if complete {
		for _, child := range children {
			if child.Enabled && !seen[child.Config["cluster_arn"]] {
				if err := s.repo.SetEnabled(ctx, child.ID, false); err != nil {
					errs = append(errs, err)
				} else {
					result.Disabled++
				}
			}
		}
	}
	return result, errors.Join(errs...)
}

// EKSManagedParents exposes only parent IDs, not connector configuration.
func (s *Service) EKSManagedParents(ctx context.Context) (map[string]string, error) {
	rows, err := s.repo.List(ctx, false)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, row := range rows {
		if row.Type != TypeKubernetes {
			continue
		}
		if err := s.decryptInto(&row); err != nil {
			return nil, err
		}
		if id := row.Config[ChildKeyAWSConnectorID]; id != "" {
			out[row.ID] = id
		}
	}
	return out, nil
}

// SetEKSDiscovery toggles EKS discovery and its private-endpoint CIDR
// allowlist on an existing AWS connector without modifying credentials or
// other config keys. Every change writes a connector.eks_discovery_change
// audit row.
func (s *Service) SetEKSDiscovery(ctx context.Context, id string, enabled bool, allowCIDRs string, by string) error {
	allowCIDRs = strings.TrimSpace(allowCIDRs)
	if _, err := safenet.ParseAllowPrefixes(allowCIDRs); err != nil {
		return fmt.Errorf("SetEKSDiscovery: %w: %s: %w", ErrInvalidConfig, ConfigKeyEKSEndpointAllowCIDRs, err)
	}
	c, err := s.getStored(ctx, id)
	if err != nil {
		return fmt.Errorf("SetEKSDiscovery: %w", err)
	}
	if c.Type != TypeAWS {
		return fmt.Errorf("SetEKSDiscovery: %w: EKS discovery is supported only for %s connectors", ErrInvalidConfig, TypeAWS)
	}
	next := maps.Clone(c.Config)
	if next == nil {
		next = map[string]string{}
	}
	beforeEnabled := c.Config[ConfigKeyDiscoverEKS] == "true"
	beforeCIDRs := c.Config[ConfigKeyEKSEndpointAllowCIDRs]
	if enabled {
		next[ConfigKeyDiscoverEKS] = "true"
	} else {
		next[ConfigKeyDiscoverEKS] = "false"
	}
	if allowCIDRs == "" {
		delete(next, ConfigKeyEKSEndpointAllowCIDRs)
	} else {
		next[ConfigKeyEKSEndpointAllowCIDRs] = allowCIDRs
	}
	enc, err := s.encryptConfig(id, next)
	if err != nil {
		return fmt.Errorf("SetEKSDiscovery: %w", err)
	}
	if err := s.repo.UpdateConfig(ctx, id, enc); err != nil {
		return fmt.Errorf("SetEKSDiscovery: %w", err)
	}
	s.record(ctx, AuditActionEKSDiscoveryChange, id, map[string]any{
		"before": map[string]any{"enabled": beforeEnabled, "allow_cidrs": beforeCIDRs},
		"after":  map[string]any{"enabled": enabled, "allow_cidrs": allowCIDRs},
		"by":     by,
		"at":     s.now().UTC().Format(time.RFC3339),
	})
	return nil
}

// EKSDiscoveryStates exposes only the opt-in toggle and CIDR allowlist of AWS
// connectors, never credentials or other config keys.
func (s *Service) EKSDiscoveryStates(ctx context.Context) (map[string]EKSDiscoveryState, error) {
	rows, err := s.repo.List(ctx, false)
	if err != nil {
		return nil, err
	}
	out := map[string]EKSDiscoveryState{}
	for _, row := range rows {
		if row.Type != TypeAWS {
			continue
		}
		if err := s.decryptInto(&row); err != nil {
			return nil, err
		}
		out[row.ID] = EKSDiscoveryState{
			Enabled:    row.Config[ConfigKeyDiscoverEKS] == "true",
			AllowCIDRs: row.Config[ConfigKeyEKSEndpointAllowCIDRs],
		}
	}
	return out, nil
}

// resolveManagedChild merges parent credentials and inherited environment in
// memory for org-managed AWS children and AWS-managed EKS children.
func (s *Service) resolveManagedChild(ctx context.Context, c *Connector) error {
	var err error
	if c.Type == TypeAWS && c.Config[ChildKeyOrgConnectorID] != "" {
		c.Config, c.InheritedEnvironment, err = s.resolveChild(ctx, c.Config)
		return err
	}
	if c.Type == TypeKubernetes && c.Config[ChildKeyAWSConnectorID] != "" {
		c.Config, c.InheritedEnvironment, err = s.resolveEKSChild(ctx, c.Config)
		return err
	}
	return nil
}
