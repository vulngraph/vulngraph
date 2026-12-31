package imagevuln

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

type commitSource struct{ root fs.FS }

func (s commitSource) Open(context.Context, string, string) (fs.FS, func(), error) {
	return s.root, func() {}, nil
}

type commitQuerier struct{ err error }

func (c commitQuerier) VulnsFor(context.Context, []Package) (map[Package][]Vuln, error) {
	return nil, nil
}
func (c commitQuerier) VulnsForCommits(_ context.Context, commits []string) (map[string][]Vuln, error) {
	if c.err != nil {
		return nil, c.err
	}
	return map[string][]Vuln{commits[0]: {{CheckID: "CVE-2099-0001", Title: "synthetic", Severity: finding.SeverityHigh, Advisory: "TEST-1", SourceRepo: "https://example.com/repo", FixedCommit: testCommit}}}, nil
}

func TestImageCommit(t *testing.T) {
	root := sourcedFS{annotatedFS: annotatedFS{MapFS: fstest.MapFS{}, ann: map[string]string{annotationRevision: strings.ToUpper(testCommit)}}, manifest: map[string]bool{annotationRevision: true}}
	got, source := imageCommit(root, "registry.example.com/service:latest")
	require.Equal(t, testCommit, got)
	require.Equal(t, "oci_revision", source)
	root.manifest = nil // an inherited label cannot establish the app revision
	got, source = imageCommit(root, "registry.example.com/service:latest")
	require.Empty(t, got)
	require.Empty(t, source)
	got, source = imageCommit(root, "registry.example.com/service:"+testCommit)
	require.Equal(t, testCommit, got)
	require.Equal(t, "image_tag", source)
	got, source = imageCommit(root, "registry.example/service:"+strings.ToUpper(testCommit))
	require.Equal(t, testCommit, got)
	require.Equal(t, "image_tag", source)
	got, _ = imageCommit(root, "registry.example.com/service:"+testCommit[:12])
	require.Empty(t, got)
	root.manifest = map[string]bool{annotationRevision: true}
	root.ann[annotationRevision] = strings.Repeat("a", 64)
	got, source = imageCommit(root, "registry.example.com/service:latest")
	require.Equal(t, strings.Repeat("a", 64), got)
	require.Equal(t, "oci_revision", source)
}

func TestScanImageCommitWithoutPackages(t *testing.T) {
	root := sourcedFS{annotatedFS: annotatedFS{MapFS: fstest.MapFS{}, ann: map[string]string{annotationRevision: testCommit}}, manifest: map[string]bool{annotationRevision: true}}
	s := New(commitSource{root}, commitQuerier{})
	result, err := s.ScanImage(context.Background(), "sha256:example", "registry.example.com/service:latest")
	require.NoError(t, err)
	var matched []finding.Finding
	for _, f := range result.Findings {
		if f.Metadata["origin"] == "image_commit" {
			matched = append(matched, f)
		}
	}
	require.Len(t, matched, 1)
	require.Equal(t, "container_image", matched[0].ResourceType)
	require.Equal(t, "vulnerable_dependency", matched[0].Type)
	require.Equal(t, testCommit, matched[0].Metadata["commit"])
	require.Equal(t, "oci_revision", matched[0].Metadata["commit_source"])
	require.Equal(t, testCommit, matched[0].Metadata["fixed_commit"])
	_, err = New(commitSource{root}, commitQuerier{err: errors.New("incomplete")}).ScanImage(context.Background(), "sha256:example", "registry.example.com/service:latest")
	require.ErrorContains(t, err, "incomplete")
}

type noManifestSource struct{ root manifestFS }

func (s noManifestSource) Open(context.Context, string, string) (fs.FS, func(), error) {
	return nil, nil, &noManifestsError{root: s.root, err: fmt.Errorf("scratch: %w", ErrNoManifests)}
}

func TestNoManifestsStillScansRevision(t *testing.T) {
	root := manifestFS{annotations: map[string]string{annotationRevision: testCommit}, manifestKeys: map[string]bool{annotationRevision: true}}
	result, err := New(noManifestSource{root}, commitQuerier{}).ScanImage(context.Background(), "sha256:example", "registry.example/service:latest")
	require.ErrorIs(t, err, ErrNoManifests)
	require.True(t, result.CommitScanned)
	require.Equal(t, testCommit, result.ScannedCommit)
	require.Len(t, result.Findings, 1)
	require.Equal(t, testCommit, result.Findings[0].Metadata["commit"])
	result, err = New(noManifestSource{manifestFS{}}, commitQuerier{}).ScanImage(context.Background(), "sha256:example", "registry.example/service:"+testCommit)
	require.ErrorIs(t, err, ErrNoManifests)
	require.True(t, result.CommitScanned)
	require.Equal(t, testCommit, result.ScannedCommit)
	require.Len(t, result.Findings, 1)
}

func TestNoManifestsCommitQueryError(t *testing.T) {
	root := manifestFS{annotations: map[string]string{annotationRevision: testCommit}, manifestKeys: map[string]bool{annotationRevision: true}}
	queryErr := errors.New("query unavailable")
	result, err := New(noManifestSource{root}, commitQuerier{err: queryErr}).ScanImage(context.Background(), "sha256:example", "registry.example/service:latest")
	require.ErrorIs(t, err, queryErr)
	require.NotErrorIs(t, err, ErrNoManifests)
	require.Equal(t, Result{}, result)
}

func TestMaliciousCommitRemediation(t *testing.T) {
	f := imageCommitFinding("image/example", "image:tag", testCommit, "image_tag", Vuln{CheckID: "MAL-2099-1", CVE: "CVE-2099-1111"}, time.Now())
	require.Contains(t, f.Remediation, "Investigate")
	require.Contains(t, f.Remediation, "rotate credentials")
	require.Equal(t, "CVE-2099-1111", f.Metadata["cve"])
}
