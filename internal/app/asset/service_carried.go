package asset

import (
	"context"
	"fmt"
	"time"
)

// MetaInRegistryAsOf is when the registry listing behind a carried
// in_registry=true read the image (RFC 3339). A listing's own row has none.
const MetaInRegistryAsOf = "in_registry_as_of"

// registryFactHorizon bounds how long a registry listing's facts are carried
// onto rows that do not know them. Past it the listing is too old to vouch for
// the image, and the row is written with the registry unknown.
const registryFactHorizon = 72 * time.Hour

// CarriedFacts are the stored facts of one asset id that a writer which does
// not know them must not erase. RegistryListedAt is zero when no registry
// listing returned the image.
type CarriedFacts struct {
	Provider         Provider
	RegistryListedAt time.Time
	PushedAt         string
}

// prepareWrite readies rows for the write that replaces the stored ones: their
// first observation is pinned and the facts their writer does not know are
// carried forward. An interrupted or failed preparation fails the write.
func (s *Service) prepareWrite(ctx context.Context, assets []Asset) error {
	s.pinFirstDiscoveredAt(ctx, assets)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("observation interrupted: %w", err)
	}
	return s.carryForward(ctx, assets)
}

// carryForward keeps, on rows about to replace stored ones, the facts their
// writer does not know. A row replaces the stored row whole, so without it:
//
//   - a container_image row from a workload (a Kubernetes pod, another
//     account's ECS task) erases the in_registry and pushed_at a registry
//     listing recorded for the digest;
//   - a package row from an image scan, which names no provider because the
//     package is shared by every image that ships it, erases the provider
//     another writer (the repository SBOM, a VM inventory) recorded.
//
// A failed read fails the write: writing the rows without their stored facts
// would turn "in a registry" into unknown, silently.
func (s *Service) carryForward(ctx context.Context, assets []Asset) error {
	var ids []string
	for _, a := range assets {
		if needsCarry(a) {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	stored, err := s.repo.CarriedFacts(ctx, ids)
	if err != nil {
		return fmt.Errorf("carryForward: %w", err)
	}
	now := s.now()
	for i := range assets {
		prev, ok := stored[assets[i].ID]
		if ok && needsCarry(assets[i]) {
			applyCarried(&assets[i], prev, now)
		}
	}
	return nil
}

func needsCarry(a Asset) bool {
	switch a.Type {
	case "container_image":
		return a.Metadata[MetaInRegistry] != "true"
	case "package":
		return a.Provider == ""
	}
	return false
}

func applyCarried(a *Asset, prev CarriedFacts, now time.Time) {
	if a.Type == "package" {
		a.Provider = prev.Provider
		return
	}
	if prev.RegistryListedAt.Unix() <= 0 || now.Sub(prev.RegistryListedAt) > registryFactHorizon {
		return
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	a.Metadata[MetaInRegistry] = "true"
	a.Metadata[MetaInRegistryAsOf] = prev.RegistryListedAt.UTC().Format(time.RFC3339)
	if a.Metadata[MetaPushedAt] == "" && prev.PushedAt != "" {
		a.Metadata[MetaPushedAt] = prev.PushedAt
	}
}
