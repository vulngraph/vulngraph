package imagevuln

import (
	"archive/tar"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/execpath"
)

func hasExec(e Executables, p string) bool {
	_, ok := slices.BinarySearch(e.Hashes, execpath.Hash(p))
	return ok
}

// The set is the merged filesystem's executables: a newer layer's whiteout
// removes an older binary, links count, and plain files do not.
func TestExecutables_MergedFilesystem(t *testing.T) {
	base := layerOf(t, 0,
		reg("usr/bin/bash", 0o755, "ELF"),
		reg("usr/bin/curl", 0o755, "ELF"),
		reg("etc/passwd", 0o644, "root:x:0:0"),
		entry{hdr: tar.Header{Name: "bin/sh", Typeflag: tar.TypeSymlink, Linkname: "dash"}},
	)
	top := layerOf(t, 0,
		reg("usr/bin/.wh.curl", 0o644, ""),
		reg("app/server", 0o750, "ELF"),
		entry{hdr: tar.Header{Name: "app/server-link", Typeflag: tar.TypeLink, Linkname: "app/server"}},
	)
	w, err := RegistryImageSource{}.readManifests(imageOf(t, base, top))
	require.NoError(t, err)
	got := w.execs.result(w.incomplete)
	require.True(t, got.Complete)
	require.True(t, slices.IsSorted(got.Hashes))
	for _, p := range []string{"/usr/bin/bash", "/bin/sh", "/app/server", "/app/server-link"} {
		require.True(t, hasExec(got, p), p)
	}
	require.False(t, hasExec(got, "/usr/bin/curl"), "whited out in a newer layer")
	require.False(t, hasExec(got, "/etc/passwd"), "not executable")
}

// A walk that stopped early can prove presence, never absence.
func TestExecutables_IncompleteWalkIsUnknown(t *testing.T) {
	base := layerOf(t, 0, reg("usr/bin/bash", 0o755, "ELF"))
	corrupt := layerOf(t, 700, reg("app/filler", 0o644, strings.Repeat("z", 4000)))
	w, err := RegistryImageSource{}.readManifests(imageOf(t, base, corrupt))
	require.NoError(t, err)
	got := w.execs.result(w.incomplete)
	require.False(t, got.Complete)
	require.Contains(t, got.Reason, "image walk incomplete")
}

func TestExecutables_CapIsUnknown(t *testing.T) {
	r := newExecRecorder()
	for i := range MaxExecutables + 1 {
		r.note("bin/x"+strconv.Itoa(i), &tar.Header{Typeflag: tar.TypeReg, Mode: 0o755})
	}
	got := r.result("")
	require.False(t, got.Complete)
	require.Len(t, got.Hashes, MaxExecutables)
	require.Contains(t, got.Reason, "more than")
}

func TestExecutables_ViewWithoutAListIsUnknown(t *testing.T) {
	got := executablesOf(struct{}{})
	require.False(t, got.Complete)
	require.Empty(t, got.Hashes)
}
