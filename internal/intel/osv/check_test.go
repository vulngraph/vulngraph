package osv

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

type fakeScanned struct {
	rows []sqlcgen.OsvScannedPackage
	err  error
}

func (f fakeScanned) GetPackagesScannedAt(_ context.Context, arg sqlcgen.GetPackagesScannedAtParams) ([]sqlcgen.OsvScannedPackage, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []sqlcgen.OsvScannedPackage
	for _, r := range f.rows {
		for i := range arg.Names {
			if arg.Ecosystems[i] == r.Ecosystem && arg.Names[i] == r.Name && arg.Versions[i] == r.Version {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

type fakeDeps struct {
	pkgs      []asset.Asset
	truncated bool
}

func (f fakeDeps) DependencyPackages(context.Context, string, int) ([]asset.Asset, bool, error) {
	return f.pkgs, f.truncated, nil
}

func npm(name, version string, first time.Time) asset.Asset {
	return asset.Asset{ID: "pkg:npm/" + name + "@" + version, Type: "package", FirstDiscoveredAt: first,
		Metadata: map[string]string{"ecosystem": "npm", "package": name, "version": version}}
}

// New SBOM packages read finding_count 0 with nothing saying the
// advisory match had not reached them: a package is checked only once a
// refresh read its advisories after it appeared.
func TestCheckReader_PackageStates(t *testing.T) {
	scan := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	r := NewCheckReader(fakeScanned{rows: []sqlcgen.OsvScannedPackage{
		{Ecosystem: "npm", Name: "minimatch", Version: "10.2.5", ScannedAt: scan},
		{Ecosystem: "npm", Name: "ws", Version: "8.22.0", ScannedAt: scan},
	}}, nil)
	for _, tc := range []struct {
		name string
		pkg  asset.Asset
		want string
	}{
		{"scanned after it appeared", npm("minimatch", "10.2.5", scan.Add(-time.Hour)), asset.AdvisoryChecked},
		{"never scanned", npm("vite", "8.0.16", scan.Add(time.Hour)), asset.AdvisoryNotChecked},
		{"appeared after its version was scanned", npm("ws", "8.22.0", scan.Add(time.Hour)), asset.AdvisoryNotChecked},
		{"unpinned", npm("left-pad", "0.0.0", scan), asset.AdvisoryNotCheckable},
		{"a feed OSV does not serve", asset.Asset{ID: "pkg:rpm/amzn/openssl@3", Type: "package",
			Metadata: map[string]string{"ecosystem": "Amazon Linux:2023", "package": "openssl", "version": "3.0.8"}}, asset.AdvisoryOtherFeed},
		// The release-less ecosystem is every release's advisories at once.
		{"a distribution package whose release was not read", asset.Asset{ID: "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1", Type: "package",
			Metadata: map[string]string{"ecosystem": "Debian", "package": "libbrotli1", "version": "1.0.9-2+deb12u1"}}, asset.AdvisoryReleaseUnknown},
		{"ubuntu likewise", asset.Asset{ID: "pkg:deb/ubuntu/curl@7.81.0-1", Type: "package",
			Metadata: map[string]string{"ecosystem": "Ubuntu", "package": "curl", "version": "7.81.0-1"}}, asset.AdvisoryReleaseUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := r.AdvisoryCheck(t.Context(), tc.pkg)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, tc.want, got.State)
			if tc.want == asset.AdvisoryChecked {
				assert.Equal(t, scan, got.CheckedAt)
			} else {
				assert.NotEmpty(t, got.Reason)
			}
		})
	}
}

// A failed read is an error, never "checked".
func TestCheckReader_FailedReadIsAnError(t *testing.T) {
	r := NewCheckReader(fakeScanned{err: errors.New("pg down")}, nil)
	_, _, err := r.AdvisoryCheck(t.Context(), npm("vite", "8.0.16", time.Now()))
	require.Error(t, err)
}

// A repository whose SBOM read complete still says how many of its packages
// have not been checked against advisories.
func TestCheckReader_RepositorySummary(t *testing.T) {
	scan := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	scanned := fakeScanned{rows: []sqlcgen.OsvScannedPackage{{Ecosystem: "npm", Name: "minimatch", Version: "10.2.5", ScannedAt: scan}}}
	repo := asset.Asset{ID: "example-org/repo", Type: "github_repo"}

	r := NewCheckReader(scanned, fakeDeps{pkgs: []asset.Asset{npm("minimatch", "10.2.5", scan.Add(-time.Hour)), npm("vite", "8.0.16", scan.Add(time.Hour))}})
	got, ok, err := r.AdvisoryCheck(t.Context(), repo)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, asset.AdvisoryNotChecked, got.State)
	assert.Equal(t, 2, got.Packages)
	assert.Equal(t, 1, got.NotChecked)

	r = NewCheckReader(scanned, fakeDeps{pkgs: []asset.Asset{npm("minimatch", "10.2.5", scan.Add(-time.Hour))}})
	got, _, _ = r.AdvisoryCheck(t.Context(), repo)
	assert.Equal(t, asset.AdvisoryChecked, got.State)

	r = NewCheckReader(scanned, fakeDeps{})
	_, ok, err = r.AdvisoryCheck(t.Context(), repo)
	require.NoError(t, err)
	assert.False(t, ok, "a repository with no SBOM packages has nothing to say")
}
