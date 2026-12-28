package findingctx

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Inventory reads the finding's resource the way the asset page does, so the
// Where summary links to it only when that page has something to show.
// asset.Service implements it.
type Inventory interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
}

// WithInventory wires the resource read behind the Where links. Without it
// every resource is linked, as before the read existed.
func (s *Service) WithInventory(i Inventory) *Service { s.inventory = i; return s }

// resourceMissing reports whether the finding's resource is confirmed absent
// from the inventory: the asset page would answer 404. A failed read is an
// error, never "missing" — the link then stays.
func (s *Service) resourceMissing(ctx context.Context, f finding.Finding) (bool, error) {
	if s.inventory == nil || f.ResourceID == "" {
		return false, nil
	}
	_, err := s.inventory.GetInventory(ctx, f.ResourceID)
	switch {
	case errors.Is(err, asset.ErrNotFound):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("resourceMissing: %w", err)
	}
	return false, nil
}

// missingResourceNote is added to the What line of a finding whose resource
// left the inventory.
const missingResourceNote = "; it is no longer in the inventory"

// withoutResourceLinks drops every link to the finding's own resource when
// that resource left the inventory, so no line points at a page that answers
// not found. Links to other resources stay.
func withoutResourceLinks(w Where, id string) Where {
	for _, l := range []*WhereLine{&w.What, &w.Location, &w.Running, &w.Exposure, &w.Blast, &w.Origin, &w.Owner, &w.Environment, &w.Fix} {
		var kept []WhereLink
		for _, link := range l.Links {
			if link.Kind != WhereLinkAsset || link.ID != id {
				kept = append(kept, link)
			}
		}
		l.Links = kept
	}
	w.What.Text += missingResourceNote
	return w
}
