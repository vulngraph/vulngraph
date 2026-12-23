package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A row replaces the stored row whole; carryForward keeps the facts its writer
// does not know.
func TestIngest_CarriesForwardFactsTheWriterDoesNotKnow(t *testing.T) {
	now := time.Now()
	recent, stale := now.Add(-time.Hour), now.Add(-CarriedFactHorizon-time.Hour)
	listed := func(seen time.Time) Asset {
		return Asset{ID: "image/sha256:a", Type: "container_image", Provider: ProviderAWS, LastSeen: seen,
			Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}}
	}
	podRow := func(meta map[string]string) Asset {
		m := map[string]string{"image_ref": "web:1"}
		for k, v := range meta {
			m[k] = v
		}
		return Asset{ID: "image/sha256:a", Type: "container_image", Provider: ProviderKubernetes, LastSeen: now, Metadata: m}
	}
	pkg := func(p Provider) *Asset {
		return &Asset{ID: "pkg:npm/x@1", Type: "package", Provider: p, LastSeen: recent, Metadata: map[string]string{}}
	}
	cases := []struct {
		name         string
		stored       *Asset
		incoming     Asset
		wantRegistry string
		wantPushed   string
		wantProvider Provider
	}{
		{
			name: "a pod's image row keeps the ECR listing's facts", stored: ptr(listed(recent)), incoming: podRow(nil),
			wantRegistry: "true", wantPushed: "2026-12-01T00:00:00Z", wantProvider: ProviderKubernetes,
		},
		{
			name: "a push time the writer knows is its own", stored: ptr(listed(recent)),
			incoming:     podRow(map[string]string{MetaPushedAt: "2026-12-20T00:00:00Z"}),
			wantRegistry: "true", wantPushed: "2026-12-20T00:00:00Z", wantProvider: ProviderKubernetes,
		},
		{
			name: "a listing older than the horizon no longer vouches for the image", stored: ptr(listed(stale)), incoming: podRow(nil),
			wantProvider: ProviderKubernetes,
		},
		{name: "nothing stored stays unknown", incoming: podRow(nil), wantProvider: ProviderKubernetes},
		{
			name: "an image-scanned package keeps the SBOM's provider", stored: pkg(ProviderGitHub),
			incoming: *pkg(""), wantProvider: ProviderGitHub,
		},
		{
			name: "a legacy kubernetes stamp from an image scan is not carried", stored: pkg(ProviderKubernetes),
			incoming: *pkg(""), wantProvider: "",
		},
		{
			name: "a package writer that names a provider is not overridden", stored: pkg(ProviderGitHub),
			incoming: *pkg(ProviderAWS), wantProvider: ProviderAWS,
		},
		{
			name:     "a provider whose source stopped writing it past the horizon is not carried",
			stored:   &Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, LastSeen: stale, Metadata: map[string]string{}},
			incoming: *pkg(""), wantProvider: "",
		},
		{
			name: "a carried provider past the horizon is not carried again, however recent its row",
			stored: &Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, LastSeen: now,
				Metadata: map[string]string{MetaProviderAsOf: stale.UTC().Format(time.RFC3339)}},
			incoming: *pkg(""), wantProvider: "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeRepo()
			if c.stored != nil {
				f.assets[c.stored.ID] = *c.stored
			}
			require.NoError(t, NewService(f).Ingest(context.Background(), []Asset{c.incoming}, nil))
			got := f.assets[c.incoming.ID]
			require.Equal(t, c.wantRegistry, got.Metadata[MetaInRegistry])
			require.Equal(t, c.wantPushed, got.Metadata[MetaPushedAt])
			require.Equal(t, c.wantProvider, got.Provider)
		})
	}
}

// The sync job hashes and diffs the rows it hands to Ingest as what the
// collector saw. Carrying facts into them would make every later sweep's
// fresh rows differ from the stored hashes, so the connector never
// short-circuits and its images count as changed every sweep.
func TestIngest_DoesNotModifyTheCallersRows(t *testing.T) {
	now := time.Now()
	f := newFakeRepo()
	f.assets["image/sha256:a"] = Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: now.Add(-time.Hour),
		Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}}
	f.assets["pkg:npm/x@1"] = Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, LastSeen: now.Add(-time.Hour), Metadata: map[string]string{}}
	rows := []Asset{
		{ID: "image/sha256:a", Type: "container_image", Provider: ProviderKubernetes, LastSeen: now, Metadata: map[string]string{"image_ref": "web:1"}},
		{ID: "pkg:npm/x@1", Type: "package", Metadata: map[string]string{}},
	}
	hashes := []string{ContentHash(rows[0]), ContentHash(rows[1])}
	fingerprint := ConnectorFingerprint(rows)

	require.NoError(t, NewService(f).Ingest(context.Background(), rows, nil))

	require.Equal(t, "true", f.assets["image/sha256:a"].Metadata[MetaInRegistry], "the stored row has the carried facts")
	require.Equal(t, ProviderGitHub, f.assets["pkg:npm/x@1"].Provider)
	require.Equal(t, map[string]string{"image_ref": "web:1"}, rows[0].Metadata, "the caller's map is untouched")
	require.Empty(t, rows[1].Provider)
	require.Equal(t, hashes, []string{ContentHash(rows[0]), ContentHash(rows[1])})
	require.Equal(t, fingerprint, ConnectorFingerprint(rows))
}

// A listing's own row is written as it came, even beside a row of the same
// digest that is carried in the same batch.
func TestIngest_LeavesAFreshListingRowAlone(t *testing.T) {
	now := time.Now()
	f := newFakeRepo()
	f.assets["image/sha256:a"] = Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: now.Add(-time.Hour),
		Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-11-01T00:00:00Z"}}
	pod := Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: now, Metadata: map[string]string{}}
	listing := Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: now,
		Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}}
	var written []Asset
	rec := &recordingRepo{fakeRepo: f, written: &written}
	require.NoError(t, NewService(rec).Ingest(context.Background(), []Asset{pod, listing}, nil))
	require.Len(t, written, 2)
	require.Equal(t, "true", written[0].Metadata[MetaInRegistry], "the pod row is carried")
	require.Equal(t, listing.Metadata, written[1].Metadata, "the listing's own row gains no carried fact")
}

type recordingRepo struct {
	*fakeRepo
	written *[]Asset
}

func (r *recordingRepo) UpsertAssets(ctx context.Context, assets []Asset) error {
	*r.written = append(*r.written, assets...)
	return r.fakeRepo.UpsertAssets(ctx, assets)
}

// A carried row read back is still a source: the facts survive a second
// writer that does not know them, but only as of the original listing.
func TestIngest_CarriedFactsKeepTheirListingTime(t *testing.T) {
	listedAt := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	f := newFakeRepo()
	f.assets["image/sha256:a"] = Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: listedAt,
		Metadata: map[string]string{MetaInRegistry: "true"}}
	svc := NewService(f)
	for range 2 {
		row := Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: time.Now(), Metadata: map[string]string{}}
		require.NoError(t, svc.Ingest(context.Background(), []Asset{row}, nil))
	}
	got := f.assets["image/sha256:a"]
	require.Equal(t, "true", got.Metadata[MetaInRegistry])
	require.Equal(t, listedAt.Format(time.RFC3339), got.Metadata[MetaInRegistryAsOf],
		"re-carrying must not refresh the listing time, or a deleted image stays listed forever")
}

// The same for a package provider: once the SBOM stops writing the package,
// image scans re-carry github only as of the SBOM's last write.
func TestIngest_CarriedProviderKeepsItsSourceTime(t *testing.T) {
	sourcedAt := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	f := newFakeRepo()
	f.assets["pkg:npm/x@1"] = Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, LastSeen: sourcedAt,
		Metadata: map[string]string{}}
	svc := NewService(f)
	for range 2 {
		row := Asset{ID: "pkg:npm/x@1", Type: "package", LastSeen: time.Now(), Metadata: map[string]string{}}
		require.NoError(t, svc.Ingest(context.Background(), []Asset{row}, nil))
	}
	got := f.assets["pkg:npm/x@1"]
	require.Equal(t, ProviderGitHub, got.Provider)
	require.Equal(t, sourcedAt.Format(time.RFC3339), got.Metadata[MetaProviderAsOf],
		"re-carrying must not refresh the source time, or a package the SBOM dropped stays github forever")

	svc.now = func() time.Time { return sourcedAt.Add(CarriedFactHorizon + time.Hour) }
	row := Asset{ID: "pkg:npm/x@1", Type: "package", LastSeen: time.Now(), Metadata: map[string]string{}}
	require.NoError(t, svc.Ingest(context.Background(), []Asset{row}, nil))
	require.Empty(t, f.assets["pkg:npm/x@1"].Provider, "past the horizon the provider clears")
}

// A failed stored-facts read does not lose the write: the rows are written
// without carried facts, which read as unknown.
func TestIngest_FailedStoredFactsReadWritesWithoutThem(t *testing.T) {
	f := newFakeRepo()
	f.carriedErr = errors.New("clickhouse: timeout")
	row := Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: time.Now(), Metadata: map[string]string{"image_id": "sha256:a"}}
	svc := NewService(f)
	require.NoError(t, svc.Ingest(context.Background(), []Asset{row}, nil))
	require.Contains(t, f.assets, "image/sha256:a")
	require.NotContains(t, f.assets["image/sha256:a"].Metadata, MetaInRegistry)
	l, err := svc.Locations(context.Background(), "image/sha256:a", LocationsFilter{})
	require.NoError(t, err)
	require.False(t, imageByID(t, l, "image/sha256:a").InRegistryKnown)
}

// The change log diffs the stored row, which may carry a listing's facts,
// against the collector's row, which never has them: their absence there is
// unknown, not a removal.
func TestDiffFields_CarriedRegistryFactsAreNotRemovals(t *testing.T) {
	stored := Asset{ID: "image/sha256:a", Type: "container_image", Metadata: map[string]string{
		"image_ref": "web:1", MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z", MetaInRegistryAsOf: "2026-12-22T00:00:00Z",
	}}
	pod := Asset{ID: "image/sha256:a", Type: "container_image", Metadata: map[string]string{"image_ref": "web:2"}}
	listing := Asset{ID: "image/sha256:a", Type: "container_image", Metadata: map[string]string{"image_ref": "web:1", MetaInRegistry: "true"}}
	cases := []struct {
		name string
		next Asset
		want []string
	}{
		{"a workload's row", pod, []string{"meta:image_ref"}},
		{"a listing's row without a push time did drop it", listing, []string{"meta:pushed_at"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var fields []string
			for _, ch := range DiffFields(stored, c.next) {
				fields = append(fields, ch.Field)
			}
			require.Equal(t, c.want, fields)
		})
	}
}

// A package row carried a provider; the image scan's row never has its time.
func TestDiffFields_CarriedProviderTimeIsNotARemoval(t *testing.T) {
	stored := Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, Metadata: map[string]string{
		"version": "1", MetaProviderAsOf: "2026-12-22T00:00:00Z",
	}}
	for _, next := range []Asset{
		{ID: "pkg:npm/x@1", Type: "package", Metadata: map[string]string{"version": "1"}},
		{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, Metadata: map[string]string{"version": "1"}},
	} {
		require.Empty(t, DiffFields(stored, next))
	}
}

func ptr(a Asset) *Asset { return &a }
