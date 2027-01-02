package imagevuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

type countedSource struct {
	root  fs.FS
	opens int
}

func (s *countedSource) Open(context.Context, string, string) (fs.FS, func(), error) {
	s.opens++
	return s.root, func() {}, nil
}

type memoryExtractCache struct {
	fingerprint    string
	data           []byte
	getErr, putErr error
	puts           int
}

func (c *memoryExtractCache) Get(_ context.Context, _, fingerprint string) (ExtractedImage, bool, error) {
	if c.getErr != nil {
		return ExtractedImage{}, false, c.getErr
	}
	if c.fingerprint != fingerprint || c.data == nil {
		return ExtractedImage{}, false, nil
	}
	img, err := UnmarshalExtracted(c.data)
	return img, err == nil, err
}

func (c *memoryExtractCache) Put(_ context.Context, _, fingerprint string, img ExtractedImage) error {
	c.puts++
	if c.putErr != nil {
		return c.putErr
	}
	var err error
	c.data, err = MarshalExtracted(img)
	c.fingerprint = fingerprint
	return err
}

func completeExtractFixture() manifestFS {
	f := newFixtureFS()
	files := make(map[string][]byte, len(f))
	for path, entry := range f {
		files[path] = entry.Data
	}
	return manifestFS{
		files:        files,
		packages:     []pkginventory.InstalledPackage{{Ecosystem: "npm", Name: "zero", Version: "0.0.0"}},
		executables:  Executables{Hashes: []uint64{1, 2}, Complete: true},
		content:      &contentscan.Result{Complete: true, Hits: []contentscan.Hit{{Kind: contentscan.KindSecret, Rule: "test", Title: "test secret", Path: "/x", Fingerprint: "abc"}}},
		annotations:  map[string]string{annotationSource: "https://github.com/example/app", annotationRevision: strings.Repeat("a", 40), annotationBaseName: "base:1"},
		manifestKeys: map[string]bool{annotationSource: true, annotationRevision: true},
	}
}

func comparableResult(r Result) Result {
	for i := range r.Assets {
		r.Assets[i].DiscoveredAt = time.Time{}
		r.Assets[i].LastSeen = time.Time{}
	}
	for i := range r.Findings {
		r.Findings[i].DetectedAt = time.Time{}
	}
	return r
}

func TestExtractCacheWarmParityAndLiveAdvisories(t *testing.T) {
	ctx := context.Background()
	source := &countedSource{root: completeExtractFixture()}
	cache := &memoryExtractCache{}
	zero := Package{Ecosystem: "npm", Name: "zero", Version: "0.0.0"}
	vulns := &fakeVulns{byPkg: map[Package][]Vuln{zero: {{CheckID: "MAL-test", Title: "bad", Severity: finding.SeverityHigh}}}}
	s := New(source, vulns).WithExtractCache(cache, "v1")
	cold, err := s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	warm, err := s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	require.Equal(t, comparableResult(cold), comparableResult(warm))
	require.Equal(t, 1, source.opens)
	require.Equal(t, 1, cache.puts)
	require.Contains(t, vulns.got, zero)

	vulns.byPkg[zero] = append(vulns.byPkg[zero], Vuln{CheckID: "CVE-new", Severity: finding.SeverityCritical})
	updated, err := s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	require.Len(t, updated.Findings, len(warm.Findings)+1)
	require.Equal(t, 1, source.opens)

	s.vulns = nil
	disabled, err := s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	require.Equal(t, asset.CVEGapAdvisorySourceDisabled, disabled.OSCVEGap)
	s.vulns = vulns
	reenabled, err := s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	require.Equal(t, warm.OSCVEGap, reenabled.OSCVEGap)
	require.Equal(t, 1, source.opens)

	s.WithExtractCache(cache, "v2")
	_, err = s.ScanImage(ctx, "sha256:abc", "example/image:1")
	require.NoError(t, err)
	require.Equal(t, 2, source.opens)
}

func TestExtractCacheDegradedNotStored(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*manifestFS)
	}{
		{"incomplete walk", func(m *manifestFS) { m.incomplete = "truncated" }},
		{"language gap", func(m *manifestFS) { m.languageGap = "truncated" }},
		{"content incomplete", func(m *manifestFS) { m.content.Complete = false }},
		{"executables incomplete", func(m *manifestFS) { m.executables.Complete = false }},
		{"metadata unreadable", func(m *manifestFS) { m.annotationsIncomplete = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := completeExtractFixture()
			tc.change(&root)
			source, cache := &countedSource{root: root}, &memoryExtractCache{}
			s := New(source, &fakeVulns{}).WithExtractCache(cache, "v1")
			for range 2 {
				_, err := s.ScanImage(context.Background(), "sha256:abc", "image:1")
				require.NoError(t, err)
			}
			require.Equal(t, 2, source.opens)
			require.Zero(t, cache.puts)
		})
	}
}

func TestExtractCacheErrorsFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cache *memoryExtractCache
	}{
		{"read", &memoryExtractCache{getErr: errors.New("unavailable")}},
		{"corrupt", &memoryExtractCache{fingerprint: "v1", data: []byte("broken")}},
		{"write", &memoryExtractCache{putErr: errors.New("unavailable")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &countedSource{root: completeExtractFixture()}
			s := New(source, &fakeVulns{}).WithExtractCache(tc.cache, "v1")
			res, err := s.ScanImage(context.Background(), "sha256:abc", "image:1")
			require.NoError(t, err)
			require.NotEmpty(t, res.Assets)
			require.Equal(t, 1, source.opens)
		})
	}
}

func TestUnmarshalExtractedRejectsCorruptAndOversized(t *testing.T) {
	for _, raw := range []string{"{}", `{"version":1,"image":{}}`, strings.Repeat("x", maxExtractedBytes+1)} {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, err := w.Write([]byte(raw))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		_, err = UnmarshalExtracted(b.Bytes())
		require.Error(t, err)
	}
}

func TestUnmarshalExtractedRejectsOldSchema(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, err := w.Write([]byte(`{"version":` + version + `,"image":{"Base":{"Source":"unknown"},"Executables":{"Complete":true}}}`))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		_, err = UnmarshalExtracted(b.Bytes())
		require.Error(t, err)
	}
}

func TestReferenceDigestMismatchRejectedEvenOnCacheHit(t *testing.T) {
	d1, d2 := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	_, err := pullReference("example/image@"+d1, d2)
	require.Error(t, err)
	source := &countedSource{root: completeExtractFixture()}
	cache := &memoryExtractCache{}
	s := New(source, &fakeVulns{}).WithExtractCache(cache, "v1")
	_, err = s.ScanImage(context.Background(), d2, "example/image:tag")
	require.NoError(t, err)
	_, err = s.ScanImage(context.Background(), d2, "example/image@"+d1)
	require.Error(t, err)
	require.Equal(t, 1, source.opens)
}

func TestRegistryCacheRejectsInvalidReference(t *testing.T) {
	cache := &memoryExtractCache{fingerprint: "v1"}
	var err error
	cache.data, err = MarshalExtracted(ExtractedImage{Base: BaseIdentity{Source: BaseSourceUnknown}, Executables: Executables{Complete: true}})
	require.NoError(t, err)
	s := New(RegistryImageSource{}, &fakeVulns{}).WithExtractCache(cache, "v1")
	_, err = s.ScanImage(context.Background(), "sha256:"+strings.Repeat("a", 64), "")
	require.ErrorContains(t, err, "empty image reference")
}

func TestExtractCacheQueriesCommitOnEveryRun(t *testing.T) {
	root := completeExtractFixture()
	source := &countedSource{root: root}
	s := New(source, commitQuerier{}).WithExtractCache(&memoryExtractCache{}, "v1")
	for range 2 {
		result, err := s.ScanImage(context.Background(), "sha256:abc", "image:latest")
		require.NoError(t, err)
		require.True(t, result.CommitScanned)
		require.Equal(t, strings.Repeat("a", 40), result.ScannedCommit)
		require.Contains(t, result.Findings[len(result.Findings)-1].Metadata, "commit")
	}
	require.Equal(t, 1, source.opens)
	s.vulns = commitQuerier{err: errors.New("OSV unavailable")}
	_, err := s.ScanImage(context.Background(), "sha256:abc", "image:latest")
	require.ErrorContains(t, err, "OSV unavailable")
	require.Equal(t, 1, source.opens)
}

func TestExtractCacheTagCommitRemainsLive(t *testing.T) {
	root := completeExtractFixture()
	root.manifestKeys[annotationRevision] = false
	source := &countedSource{root: root}
	s := New(source, commitQuerier{}).WithExtractCache(&memoryExtractCache{}, "v1")
	first, err := s.ScanImage(context.Background(), "sha256:abc", "image:"+testCommit)
	require.NoError(t, err)
	require.Equal(t, testCommit, first.ScannedCommit)
	second, err := s.ScanImage(context.Background(), "sha256:abc", "image:"+strings.Repeat("b", 40))
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("b", 40), second.ScannedCommit)
	require.Equal(t, 1, source.opens)
}

func TestExtractCacheKeepsSourceCoordinates(t *testing.T) {
	root := completeExtractFixture()
	root.files["var/lib/dpkg/status"] = []byte("Package: libexample\nVersion: 2.0-1\nSource: example (1.9-2)\nStatus: install ok installed\n\n")
	source := &countedSource{root: root}
	vulns := &fakeVulns{}
	s := New(source, vulns).WithExtractCache(&memoryExtractCache{}, "v1")
	for range 2 {
		result, err := s.ScanImage(context.Background(), "sha256:abc", "image:latest")
		require.NoError(t, err)
		require.Contains(t, vulns.got, Package{Ecosystem: "Debian:12", Name: "example", Version: "1.9-2"})
		var found bool
		for _, a := range result.Assets {
			if a.Name == "libexample" {
				found = true
				require.Equal(t, "example", a.Metadata[pkginventory.MetaSourcePackage])
				require.Equal(t, "1.9-2", a.Metadata[pkginventory.MetaSourceVersion])
			}
		}
		require.True(t, found)
	}
	require.Equal(t, 1, source.opens)
}

func TestExtractCacheMissingOSReleaseRemainsUnknown(t *testing.T) {
	root := completeExtractFixture()
	delete(root.files, "etc/os-release")
	source := &countedSource{root: root}
	s := New(source, &fakeVulns{}).WithExtractCache(&memoryExtractCache{}, "v1")
	for range 2 {
		result, err := s.ScanImage(context.Background(), "sha256:abc", "image:latest")
		require.NoError(t, err)
		require.Equal(t, asset.CVEGapUnknownRelease, result.OSCVEGap)
	}
	require.Equal(t, 1, source.opens)
}
