package findingctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
)

type fakeSupersessions struct {
	links supersede.Links
	err   error
}

func (f fakeSupersessions) Links(context.Context, string) (supersede.Links, error) {
	return f.links, f.err
}

// A re-keyed finding names where it went; an unread supersession is unknown,
// never "none".
func TestContext_SupersessionLinks(t *testing.T) {
	f := finding.Finding{ID: "old", Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/debian/x@1"}
	s := svc(fakeFindings{f: f}, fakeReason{err: reasoncache.ErrNotFound}, fakeFactors{})
	got, err := s.Context(t.Context(), "old")
	require.NoError(t, err)
	require.False(t, got.SupersessionKnown, "no reader wired")

	s.WithSupersessions(fakeSupersessions{links: supersede.Links{SupersededBy: []string{"new-a", "new-b"}}})
	got, err = s.Context(t.Context(), "old")
	require.NoError(t, err)
	require.True(t, got.SupersessionKnown)
	require.Equal(t, []string{"new-a", "new-b"}, ToResponse(got).SupersededBy)

	s.WithSupersessions(fakeSupersessions{err: errors.New("postgres unavailable")})
	got, err = s.Context(t.Context(), "old")
	require.NoError(t, err)
	require.False(t, got.SupersessionKnown)
}

type fakeInventory struct{ err error }

func (f fakeInventory) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{ID: id}, f.err
}

// The finding page of a host that left the inventory linked to an asset page
// that answers not found. A confirmed absence drops the links to it and says
// so; a failed read is not an absence and keeps them.
func TestContext_MissingResourceIsNotLinked(t *testing.T) {
	f := finding.Finding{ID: "f1", Source: "vm_vuln", ResourceID: "i-0example", ResourceName: "example-host",
		ResourceType: "ec2_instance", Region: "us-east-1"}
	for _, tc := range []struct {
		name   string
		inv    Inventory
		linked bool
	}{
		{"present", fakeInventory{}, true},
		{"gone", fakeInventory{err: asset.ErrNotFound}, false},
		{"read failed", fakeInventory{err: errors.New("clickhouse unavailable")}, true},
		{"no reader", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := svc(fakeFindings{f: f}, fakeReason{err: reasoncache.ErrNotFound}, fakeFactors{})
			if tc.inv != nil {
				s.WithInventory(tc.inv)
			}
			got, err := s.Context(t.Context(), "f1")
			require.NoError(t, err)
			w := got.Where
			for _, l := range []WhereLine{w.What, w.Location, w.Running, w.Exposure, w.Blast, w.Origin, w.Owner, w.Environment, w.Fix} {
				for _, link := range l.Links {
					require.True(t, tc.linked, "a line links to the missing resource: %+v", l)
					require.Equal(t, "i-0example", link.ID)
				}
			}
			require.Equal(t, tc.linked, len(w.What.Links) == 1)
			require.Equal(t, !tc.linked, w.What.Text == "EC2 instance example-host"+missingResourceNote, w.What.Text)
		})
	}
}
