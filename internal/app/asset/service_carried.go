package asset

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// MetaInRegistryAsOf is when the registry listing behind a carried
// in_registry=true read the image, and MetaProviderAsOf when the package
// source behind a carried provider wrote it (RFC 3339). A source's own row has
// neither: it is as of its last_seen.
const (
	MetaInRegistryAsOf = "in_registry_as_of"
	MetaProviderAsOf   = "provider_as_of"
)

// CarriedFactHorizon bounds how long a source vouches for a fact another
// writer does not know: a registry listing for an image it returned, a package
// source for the provider it wrote. Past it the fact is not carried onto rows
// that do not know it, and a stored carried registry verdict reads as unknown.
// A carry never refreshes the source's time, so a fact whose source stopped
// writing it expires even while other writers keep rewriting the row.
const CarriedFactHorizon = 72 * time.Hour

// packageSourceProviders are the providers a real package source writes on a
// package row: the repository SBOM (github) and VM inventories (aws, gcp,
// azure). Only these are carried onto an image-scanned package row, which names
// none. "kubernetes" is not one: earlier image scans stamped it on every
// package they found, and carrying it would keep that guess forever.
var packageSourceProviders = []string{
	string(ProviderGitHub), string(ProviderAWS), string(ProviderGCP), string(ProviderAzure),
}

// CarriedFacts are the stored facts of one asset id that a writer which does
// not know them must not erase. Provider is the latest one a package source
// wrote, as of ProviderAt; RegistryListedAt is zero when no registry listing
// returned the image.
type CarriedFacts struct {
	Provider         Provider
	ProviderAt       time.Time
	RegistryListedAt time.Time
	PushedAt         string
}

// prepareWrite returns the rows to write in place of the stored ones: their
// first observation is pinned and the facts their writer does not know are
// carried forward onto copies, so the caller's rows, which the sync job hashes
// and diffs as what the collector saw, keep only what the collector saw. An
// interrupted preparation fails the write.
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
// metadata map. A failed read is logged and the rows are written without
// carried facts, as pinFirstDiscoveredAt does: a missing carried fact reads
// as unknown, never as false, and failing the write would lose the sweep. An
// interrupted caller fails instead: the write detaches into its own budget,
// so it would otherwise land and erase the stored facts for nothing.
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
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("carried facts interrupted: %w", ctxErr)
		}
		log.FromContext(ctx).Warn().Err(err).Int("rows", len(ids)).
			Msg("asset: carried-facts lookup failed — rows written without them; their registry verdict and package provider read as unknown")
		return assets, nil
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
		if prev.Provider == "" || !CarriedFactFresh(prev.ProviderAt, now) {
			return a, false
		}
		a.Provider = prev.Provider
		a.Metadata = withMeta(a.Metadata, MetaProviderAsOf, prev.ProviderAt.UTC().Format(time.RFC3339))
		return a, true
	}
	if !CarriedFactFresh(prev.RegistryListedAt, now) {
		return a, false
	}
	a.Metadata = withMeta(a.Metadata, MetaInRegistry, "true")
	a.Metadata[MetaInRegistryAsOf] = prev.RegistryListedAt.UTC().Format(time.RFC3339)
	if a.Metadata[MetaPushedAt] == "" && prev.PushedAt != "" {
		a.Metadata[MetaPushedAt] = prev.PushedAt
	}
	return a, true
}

// withMeta returns a copy of m with k set to v; m itself is never modified.
func withMeta(m map[string]string, k, v string) map[string]string {
	out := maps.Clone(m)
	if out == nil {
		out = map[string]string{}
	}
	out[k] = v
	return out
}

// CarriedFactFresh reports whether a source that wrote a fact at `at` still
// vouches for it at now (CarriedFactHorizon). A zero time is no source.
func CarriedFactFresh(at, now time.Time) bool {
	return at.Unix() > 0 && now.Sub(at) <= CarriedFactHorizon
}
