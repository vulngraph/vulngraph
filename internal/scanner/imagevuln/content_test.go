package imagevuln

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

// Built at run time so the source holds nothing a secret scanner flags.
var testToken = "gh" + "p_" + strings.Repeat("aB3", 12)

// writeTar writes entries as an uncompressed tar stream.
func writeTar(w io.Writer, entries ...entry) error {
	tw := tar.NewWriter(w)
	for _, e := range entries {
		hdr := e.hdr
		if err := tw.WriteHeader(&hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.body); err != nil {
			return err
		}
	}
	return tw.Close()
}

// The walk hands every regular file of every layer to the content scan: a
// secret in a plain file, in a language manifest and in an executable is
// found, and so is one a newer layer deletes, marked as removed.
func TestContentScan_LayerWalk(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{}, nil)}
	base := layerOf(t, 0,
		reg("app/.env", 0o644, "TOKEN="+testToken+"\n"),
		reg("app/node_modules/x/package.json", 0o644, `{"name":"x","version":"1.0.0","token":"`+testToken+`"}`),
	)
	top := layerOf(t, 0,
		reg("usr/local/bin/run.sh", 0o755, "#!/bin/sh\nexport T="+testToken+"\n"),
	)
	w, err := src.readManifests(imageOf(t, base, top))
	require.NoError(t, err)
	res := w.contentResult()
	require.NotNil(t, res)
	require.True(t, res.Complete)
	var paths []string
	for _, h := range res.Hits {
		require.False(t, h.Removed, h.Path)
		paths = append(paths, h.Path)
	}
	require.ElementsMatch(t, []string{"/app/.env", "/app/node_modules/x/package.json", "/usr/local/bin/run.sh"}, paths)
}

// COPY creds, then RUN rm creds: the running container has no creds, but the
// first layer still holds them, so the scan reports them, marked removed.
// Overwriting the file in a later layer is the same.
func TestContentScan_SecretDeletedInALaterLayerIsFound(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{}, nil)}
	first := layerOf(t, 0,
		reg("app/creds", 0o600, "TOKEN="+testToken+"\n"),
		reg("app/config", 0o644, "TOKEN=gh"+"p_"+strings.Repeat("cD4", 12)+"\n"),
	)
	second := layerOf(t, 0,
		reg("app/.wh.creds", 0o644, ""),
		reg("app/config", 0o644, "nothing here\n"),
	)
	w, err := src.readManifests(imageOf(t, first, second))
	require.NoError(t, err)
	res := w.contentResult()
	require.True(t, res.Complete)
	require.Len(t, res.Hits, 2)
	for _, h := range res.Hits {
		require.True(t, h.Removed, h.Path)
	}
	fs := contentFindings("image/sha256:a", "app:1", *res, time.Now())
	require.Len(t, fs, 2)
	for _, f := range fs {
		require.Equal(t, "secret", f.Type)
		require.Equal(t, "true", f.Metadata["removed_by_later_layer"])
		require.Contains(t, f.Description, "earlier layer still holds it")
	}
}

// A file whose identical copy is in the merged filesystem is reported once,
// as the live copy.
func TestContentScan_SameSecretInTwoLayersIsOneHit(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{}, nil)}
	body := "TOKEN=" + testToken + "\n"
	w, err := src.readManifests(imageOf(t, layerOf(t, 0, reg("app/.env", 0o644, body)), layerOf(t, 0, reg("app/.env", 0o644, body))))
	require.NoError(t, err)
	res := w.contentResult()
	require.Len(t, res.Hits, 1)
	require.False(t, res.Hits[0].Removed)
}

// A walk that stopped early did not reach every file: the content scan is
// incomplete, and the scan raises a coverage finding.
func TestContentScan_IncompleteWalkIsAGap(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{}, nil)}
	base := layerOf(t, 0, reg("app/.env", 0o644, "TOKEN="+testToken))
	corrupt := layerOf(t, 700, reg("app/filler", 0o644, strings.Repeat("z", 4000)))
	w, err := src.readManifests(imageOf(t, base, corrupt))
	require.NoError(t, err)
	res := w.contentResult()
	require.False(t, res.Complete)
	require.NotEmpty(t, res.Reason)

	fs := contentFindings("image/sha256:a", "app:1", *res, time.Now())
	require.Len(t, fs, 1)
	require.Equal(t, "coverage", fs[0].Type)
	require.Equal(t, ContentCoverageFindingID("sha256:a"), fs[0].ID)
}

// A walk cut short by its stream budget before an older layer leaves the
// content scan incomplete even though every file it did read was searched:
// the unread layer may hold a secret.
func TestContentScan_UnreadLayerIsAGap(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{}, nil), MaxStreamBytes: 1}
	base := layerOf(t, 0, reg("app/.env", 0o644, "TOKEN="+testToken))
	top := layerOf(t, 0, reg("app/readme", 0o644, "nothing"))
	w, err := src.readManifests(imageOf(t, base, top))
	require.NoError(t, err)
	res := w.contentResult()
	require.Empty(t, res.Hits)
	require.False(t, res.Complete, "an unread layer is not a clean one")
	require.Contains(t, res.Reason, "image walk incomplete")
}

// Without a content scanner the walk reads no bodies for it and reports none.
func TestContentScan_OffByDefault(t *testing.T) {
	w, err := RegistryImageSource{}.readManifests(imageOf(t, layerOf(t, 0, reg("app/.env", 0o644, "TOKEN="+testToken))))
	require.NoError(t, err)
	require.Nil(t, w.contentResult())
	_, ok := contentOf(manifestFS{})
	require.False(t, ok)
}

// A hit becomes a finding that names the location and fingerprint, never the
// value.
func TestContentFindings_NeverHoldTheSecret(t *testing.T) {
	res := contentscan.Result{Complete: true, Hits: []contentscan.Hit{
		{Kind: contentscan.KindSecret, Rule: "github-token", Title: "GitHub token", Path: "/app/.env", Line: 3, Fingerprint: "0123456789abcdef"},
		{Kind: contentscan.KindMalware, Rule: "malware-sha256", Title: "Known malware hash", Path: "/usr/bin/x", Fingerprint: strings.Repeat("ab", 32)},
	}}
	fs := contentFindings("image/sha256:a", "app:1", res, time.Now())
	require.Len(t, fs, 2)
	require.Equal(t, ContentSource, fs[0].Source)
	require.Equal(t, "secret", fs[0].Type)
	require.Equal(t, finding.SeverityHigh, fs[0].Severity)
	require.Equal(t, "/app/.env", fs[0].Metadata["path"])
	require.Equal(t, "0123456789abcdef", fs[0].Metadata["fingerprint"])
	require.Equal(t, "malware", fs[1].Type)
	require.Equal(t, finding.SeverityCritical, fs[1].Severity)
	for _, f := range fs {
		require.NotContains(t, f.Description+f.Title, testToken)
	}
}

// FuzzLayerContent walks two arbitrary layer streams, newest first, with the
// content scan on: no panic, and a scan reported complete only when the walk
// itself was. Two layers, so the newer one's whiteouts and replacements send
// the older one's files down the removed path. It feeds the tar streams
// straight to the walk (readStream) rather than building an image, whose
// layer digests and compression would cost far more per input than the walk.
func FuzzLayerContent(f *testing.F) {
	var top, base bytes.Buffer
	_ = writeTar(&top, reg("app/.wh.creds", 0o644, ""), reg("app/config", 0o644, "nothing"), reg("usr/bin/x", 0o755, "ELF"))
	_ = writeTar(&base, reg("app/creds", 0o600, "TOKEN="+testToken), reg("app/config", 0o644, "TOKEN="+testToken), reg("app/.env", 0o644, "TOKEN="+testToken))
	f.Add(top.Bytes(), base.Bytes())
	top.Reset()
	_ = writeTar(&top, reg("app/.wh..wh..opq", 0o644, ""))
	f.Add(top.Bytes(), base.Bytes())
	f.Add([]byte{}, []byte{})
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{MaxTotalBytes: 1 << 20, MaxFiles: 1000}, nil)}
	f.Fuzz(func(t *testing.T, newer, older []byte) {
		w := src.newManifestWalk()
		for _, layer := range [][]byte{newer, older} {
			if _, err := w.readStream(bytes.NewReader(layer), 1<<20); err != nil {
				w.markIncomplete(err.Error())
				break
			}
		}
		res := w.contentResult()
		if res.Complete && w.incomplete != "" {
			t.Fatalf("content scan complete over an incomplete walk: %s", w.incomplete)
		}
		for _, h := range res.Hits {
			if h.Path == "" || h.Fingerprint == "" {
				t.Fatalf("hit without a location or fingerprint: %+v", h)
			}
		}
	})
}

// A build tree a later layer deletes is read first (layers are newest-first)
// but spends its own budget: it cannot starve the base layer the container
// runs. The scan says the removed files were cut short.
func TestContentScan_RemovedFilesCannotStarveLiveOnes(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{MaxFiles: 3}, nil)}
	base := layerOf(t, 0, reg("app/.env", 0o644, "TOKEN="+testToken+"\n"))
	var tree []entry
	for i := range 10 {
		tree = append(tree, reg(fmt.Sprintf("build/f%d", i), 0o644, "x"))
	}
	build := layerOf(t, 0, tree...)
	cleanup := layerOf(t, 0, reg(".wh.build", 0o644, ""))
	w, err := src.readManifests(imageOf(t, base, build, cleanup))
	require.NoError(t, err)
	res := w.contentResult()
	require.Len(t, res.Hits, 1, "the live secret in the base layer is still found")
	require.Equal(t, "/app/.env", res.Hits[0].Path)
	require.False(t, res.Complete)
	require.Contains(t, res.Reason, "files a later layer deletes or replaces")
}

// A known-malware file a later layer deletes keeps the note that the earlier
// layer still ships it.
func TestContentFindings_RemovedMalwareSaysSo(t *testing.T) {
	res := contentscan.Result{Complete: true, Hits: []contentscan.Hit{
		{Kind: contentscan.KindMalware, Rule: "malware-sha256", Title: "Known malware hash", Path: "/tmp/x", Fingerprint: strings.Repeat("ab", 32), Removed: true},
	}}
	fs := contentFindings("image/sha256:a", "app:1", res, time.Now())
	require.Len(t, fs, 1)
	require.Equal(t, "malware", fs[0].Type)
	require.Contains(t, fs[0].Description, "earlier layer still holds it")
	require.Equal(t, "true", fs[0].Metadata["removed_by_later_layer"])
}

// Hits on removed files have their own cap: ten deleted .env files in a top
// layer cannot spend the live files' hits and hide the secret the container
// ships. Every bound reached is named in the reason.
func TestContentScan_RemovedHitsCannotHideLiveOnes(t *testing.T) {
	src := RegistryImageSource{Content: contentscan.New(contentscan.Limits{MaxHits: 3}, nil)}
	base := layerOf(t, 0, reg("app/.env", 0o644, "TOKEN="+testToken+"\n"))
	var tree []entry
	for i := range 10 {
		tree = append(tree, reg(fmt.Sprintf("build/%d/.env", i), 0o644, "TOKEN="+testToken+"\n"))
	}
	build := layerOf(t, 0, tree...)
	cleanup := layerOf(t, 0, reg(".wh.build", 0o644, ""))
	w, err := src.readManifests(imageOf(t, base, build, cleanup))
	require.NoError(t, err)
	res := w.contentResult()
	var live []string
	for _, h := range res.Hits {
		if !h.Removed {
			live = append(live, h.Path)
		}
	}
	require.Equal(t, []string{"/app/.env"}, live, "the live secret is still found")
	require.False(t, res.Complete)
	require.Contains(t, res.Reason, "files a later layer deletes or replaces: more than 3 secret or malware hits")
}
