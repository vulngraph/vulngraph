package asset

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
)

// MetaInRegistryAsOf is when the registry listing behind a carried
// in_registry=true read the image (RFC 3339). A listing's own row has none.
const MetaInRegistryAsOf = "in_registry_as_of"

// RegistryFactHorizon bounds how long a registry listing vouches for an image
// it returned: past it the facts are not carried onto rows that do not know
// them, and a stored carried verdict reads as unknown.
const RegistryFactHorizon = 72 * time.Hour

// packageSourceProviders are the providers a real package source writes on a
// package row: the repository SBOM (github) and VM inventories (aws, gcp,
// azure). Only these are carried onto an image-scanned package row, which names
// none. "kubernetes" is not one: earlier image scans stamped it on every
// package they found, and carrying it would keep that guess forever. A carried
// provider is sticky until its source rewrites the row.
var packageSourceProviders = []string{
	string(ProviderGitHub), string(ProviderAWS), string(ProviderGCP), string(ProviderAzure),
}

// CarriedFacts are the stored facts of one asset id that a writer which does
// not know them must not erase. Provider is the latest one a package source
// wrote; RegistryListedAt is zero when no registry listing returned the image.
type CarriedFacts struct {
	Provider         Provider
	RegistryListedAt time.Time
	PushedAt         string
}

// prepareWrite returns the rows to write in place of the stored ones: their
// first observation is pinned and the facts their writer does not know are
// carried forward onto copies, so the caller's rows, which the sync job hashes
// and diffs as what the collector saw, keep only what the collector saw. An
// interrupted or failed preparation fails the write.
func (s *Service) prepareWrite(ctx context.Context, assets []Asset) ([]Asset, error) {
	s.pinFirstDiscoveredAt(ctx, assets)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("observation interrupted: %w", err)
	}
	return s.carryForward(ctx, assets)
}

// carryForward returns assets with the facts their writer does not know
// carried from the stored rows. A row replaces the stored row whole, so
// without it:
//
//   - a container_image row from a workload (a Kubernetes pod, another
//     account's ECS task) erases the in_registry and pushed_at a registry
//     listing recorded for the digest;
//   - a package row from an image scan, which names no provider because the
//     package is shared by every image that ships it, erases the provider a
//     package source recorded.
//
// assets is never modified: a row that gains a fact is a copy with its own
// metadata map. A failed read fails the write: writing the rows without their
// stored facts would turn "in a registry" into unknown, silently.
func (s *Service) carryForward(ctx context.Context, assets []Asset) ([]Asset, error) {
	var ids []string
	for _, a := range assets {
		if needsCarry(a) {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return assets, nil
	}
	stored, err := s.repo.CarriedFacts(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("carryForward: %w", err)
	}
	now := s.now()
	var out []Asset // a copy of assets, made on the first carried fact
	for i, a := range assets {
		prev, ok := stored[a.ID]
		if !ok || !needsCarry(a) {
			continue
		}
		carried, changed := withCarried(a, prev, now)
		if !changed {
			continue
		}
		if out == nil {
			out = slices.Clone(assets)
		}
		out[i] = carried
	}
	if out == nil {
		return assets, nil
	}
	return out, nil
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

// withCarried returns a with prev's facts, and whether any was carried.
func withCarried(a Asset, prev CarriedFacts, now time.Time) (Asset, bool) {
	if a.Type == "package" {
		if prev.Provider == "" {
			return a, false
		}
		a.Provider = prev.Provider
		return a, true
	}
	if !RegistryListingFresh(prev.RegistryListedAt, now) {
		return a, false
	}
	a.Metadata = maps.Clone(a.Metadata)
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	a.Metadata[MetaInRegistry] = "true"
	a.Metadata[MetaInRegistryAsOf] = prev.RegistryListedAt.UTC().Format(time.RFC3339)
	if a.Metadata[MetaPushedAt] == "" && prev.PushedAt != "" {
		a.Metadata[MetaPushedAt] = prev.PushedAt
	}
	return a, true
}

// RegistryListingFresh reports whether a listing at listedAt still vouches
// for the image at now (RegistryFactHorizon). A zero time is no listing.
func RegistryListingFresh(listedAt, now time.Time) bool {
	return listedAt.Unix() > 0 && now.Sub(listedAt) <= RegistryFactHorizon
}
