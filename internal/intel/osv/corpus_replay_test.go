package osv

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// The recorded corpus (internal/invariants/corpus) replayed through the real
// client. Every fact asserted here is true of the data OSV.dev served on the
// recording date in corpus/MANIFEST.json; a re-recording that changes one
// must change the assertion with it, deliberately.

func corpusClient(t *testing.T) (*Client, *corpus.Corpus) {
	t.Helper()
	c, err := corpus.Load()
	require.NoError(t, err)
	srv := httptest.NewServer(c.Handler())
	t.Cleanup(srv.Close)
	return newTestClient(srv), c
}

// binary is how refresh_osv asks for an installed binary: by the source
// package and version an inventory recorded for it.
func binary(t *testing.T, eco, name, version, source string) Package {
	t.Helper()
	p, state := QueryFor(map[string]string{"ecosystem": eco, "package": name, "version": version,
		pkginventory.MetaSourcePackage: source})
	require.Empty(t, state)
	return p
}

func replay(t *testing.T, client *Client, pkgs ...Package) map[Package]Answer {
	t.Helper()
	got := map[Package]Answer{}
	require.NoError(t, client.QueryEach(context.Background(), pkgs, time.Time{}, func(a Answer) error {
		got[a.Package] = a
		return nil
	}))
	require.Len(t, got, len(slices.Compact(slices.Clone(pkgs))))
	return got
}

func ids(vulns []Vuln) []string {
	out := make([]string, 0, len(vulns))
	for _, v := range vulns {
		out = append(out, v.ID)
	}
	slices.Sort(out)
	return out
}

// Debian 12's libbrotli1 at 1.0.9-2 is affected by CVE-2026-111497
// (DEBIAN-CVE-2026-111497 and DLA-4855-1, both fixed in 1.0.9-2+deb12u1). The
// fixed upload is affected by neither: OSV answers it with nothing.
func TestCorpus_DebianFixCarriedIsNotAffected(t *testing.T) {
	client, _ := corpusClient(t)
	vulnerable := binary(t, "Debian:12", "libbrotli1", "1.0.9-2", "brotli")
	fixed := binary(t, "Debian:12", "libbrotli1", "1.0.9-2+deb12u1", "brotli")
	got := replay(t, client, vulnerable, fixed)

	require.False(t, got[vulnerable].Incomplete)
	require.Equal(t, []string{"DEBIAN-CVE-2026-111497", "DLA-4855-1"}, ids(got[vulnerable].Vulns))
	for _, h := range Hits(vulnerable, got[vulnerable].Vulns) {
		require.Equal(t, "CVE-2026-111497", h.CheckID)
		require.Equal(t, "1.0.9-2+deb12u1", h.FixedVersion(vulnerable))
	}

	require.False(t, got[fixed].Incomplete, "a complete empty answer is what makes the fixed upload clean")
	require.Empty(t, got[fixed].Vulns)
}

// The same brotli version on Debian 11 and Debian 12 gets each release's own
// answer. Debian 12's is the CVE above. Debian 11's is empty, and OSV names
// brotli in no Debian 11 advisory at all (Known), so that empty answer is
// "OSV knows nothing", not "clean": refresh_osv must not read it as a
// measurement for a package whose name OSV does not know.
func TestCorpus_ReleaseSpecificAnswer(t *testing.T) {
	client, _ := corpusClient(t)
	bookworm := binary(t, "Debian:12", "libbrotli1", "1.0.9-2", "brotli")
	bullseye := binary(t, "Debian:11", "libbrotli1", "1.0.9-2", "brotli")
	require.Equal(t, bookworm.Name, bullseye.Name)
	require.Equal(t, bookworm.Version, bullseye.Version)

	got := replay(t, client, bookworm, bullseye)
	require.NotEmpty(t, got[bookworm].Vulns)
	require.Empty(t, got[bullseye].Vulns)
	require.False(t, got[bullseye].Incomplete)

	known, err := client.Known(context.Background(), []Package{bookworm, bullseye})
	require.NoError(t, err)
	require.True(t, known[bookworm])
	require.False(t, known[bullseye], "Debian 11 brotli is unknown to OSV, so its empty answer is not evidence")
}

// RHEL 9's kernel 5.14.0-611.5.1.el9_7 is asked by the bare "Red Hat"
// family. OSV answers 287 advisories across every Red Hat stream; the
// client keeps the 82 with a mainline RHEL 9 entry whose range holds the
// version, and those name 998 CVEs.
func TestCorpus_KernelAdvisoryVolume(t *testing.T) {
	client, c := corpusClient(t)
	kernel := Package{Ecosystem: "Red Hat:9", Name: "kernel", Version: "5.14.0-611.5.1.el9_7"}
	recorded, ok := c.Query(corpus.Key{Ecosystem: "Red Hat", Name: "kernel", Version: kernel.Version})
	require.True(t, ok)
	require.Len(t, recorded.IDs, 287)

	got := replay(t, client, kernel)
	require.False(t, got[kernel].Incomplete)
	require.Len(t, got[kernel].Vulns, 82, "the rest are RHEL 7/8, EUS and other streams")
	require.Len(t, Hits(kernel, got[kernel].Vulns), 998, "kernel errata bundle many CVEs each")
}

// Every recorded package replays complete: the recording holds every
// advisory each answer names, so no answer degrades to a lower bound.
func TestCorpus_EveryRecordedAnswerReplaysComplete(t *testing.T) {
	client, c := corpusClient(t)
	inventory := map[string]string{"Red Hat": "Red Hat:9"}
	var pkgs []Package
	for _, q := range c.Queries() {
		if q.Version == "" {
			continue
		}
		eco := q.Ecosystem
		if inv, ok := inventory[eco]; ok {
			eco = inv
		}
		pkgs = append(pkgs, Package{Ecosystem: eco, Name: q.Name, Version: q.Version})
	}
	require.NotEmpty(t, pkgs)
	got := replay(t, client, pkgs...)
	for _, p := range pkgs {
		require.False(t, got[p].Incomplete, "%v", p)
	}
}

// A package the recording never asked is an error, never an empty answer.
func TestCorpus_UnrecordedQueryFails(t *testing.T) {
	client, _ := corpusClient(t)
	err := client.QueryEach(context.Background(),
		[]Package{{Ecosystem: "Debian:12", Name: "brotli", Version: "9.9.9-1"}}, time.Time{},
		func(Answer) error { return nil })
	require.Error(t, err)
}
