package asset

import (
	"context"
	"fmt"
)

// OwnerConfigSource serves the operator's stored owner configuration
// (ownerconfig.Service). A failed read is an error, never an empty
// configuration: resolving without the operator's aliases would store and
// filter on the unfolded owner as though no alias existed.
type OwnerConfigSource interface {
	OwnerConfig(ctx context.Context) (OwnerConfig, error)
}

// WithOwnerConfig makes owner resolution consult the stored owner tag keys
// and fold owners through the stored alias groups.
func (s *Service) WithOwnerConfig(src OwnerConfigSource) *Service { s.ownerCfg = src; return s }

// OwnerConfig is the stored owner configuration, or the zero value when none
// is wired.
func (s *Service) OwnerConfig(ctx context.Context) (OwnerConfig, error) {
	if s.ownerCfg == nil {
		return OwnerConfig{}, nil
	}
	c, err := s.ownerCfg.OwnerConfig(ctx)
	if err != nil {
		return OwnerConfig{}, fmt.Errorf("OwnerConfig: %w", err)
	}
	return c, nil
}

// canonicalOwner renames a resolved owner to its alias group's canonical name.
func canonicalOwner(o Ownership, c OwnerConfig) Ownership {
	o.Team = c.Aliases.Canonical(o.Team)
	return o
}
