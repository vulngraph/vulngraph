package corpus

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"path"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// rootFS is a layout's recorded files as a filesystem, each symlink resolved
// to its target's contents.
func rootFS(t *testing.T, l Layout) fstest.MapFS {
	t.Helper()
	files, err := l.ReadFiles()
	require.NoError(t, err)
	root := fstest.MapFS{}
	for p, data := range files {
		root[p] = &fstest.MapFile{Data: data}
	}
	for _, link := range l.Symlinks {
		if data, ok := files[path.Clean(path.Join(path.Dir(link.Path), link.Target))]; ok {
			root[link.Path] = &fstest.MapFile{Data: data}
		}
	}
	return root
}

// Each recorded layout's files read back through the production package
// reader exactly as they did at record time.
func TestLayouts_ReadBackAsRecorded(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	layouts, err := c.Layouts()
	require.NoError(t, err)
	want := map[string]string{
		"debian-12-slim": "Debian:12", "debian-11-slim": "Debian:11",
		"ubuntu-24.04": "Ubuntu:24.04:LTS", "ubi9-minimal": "Red Hat:9",
	}
	seen := 0
	for _, l := range layouts {
		eco, ok := want[l.Name]
		if !ok {
			continue
		}
		seen++
		require.Equal(t, eco, l.Inventory.Ecosystem, l.Name)
		inv := pkginventory.InventoryPackages(context.Background(), rootFS(t, l))
		require.Len(t, inv.Packages, l.Inventory.Packages, l.Name)
		require.Equal(t, eco, inv.Packages[0].Ecosystem, l.Name)
		require.NotEmpty(t, l.Layers, l.Name)
		require.NotEmpty(t, l.License, l.Name)
		require.NotEmpty(t, l.Digest, l.Name)
	}
	require.Equal(t, len(want), seen)
}

// The oversized layout's base layer is past the reader's default 4 GiB
// stream budget, and the base is the only layer holding os-release and the
// package database: a newest-first walk that stops at the budget reads
// neither, so the image's packages are unknown, not absent.
func TestLayouts_OversizedBaseHoldsEveryPackageFile(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	layouts, err := c.Layouts()
	require.NoError(t, err)
	var l Layout
	for _, candidate := range layouts {
		if candidate.ExceedsStreamBudget {
			l = candidate
		}
	}
	require.Equal(t, "debian-12-slim-oversized-base", l.Name)
	require.Greater(t, l.Layers[0].UncompressedBytes, int64(4<<30))
	require.Greater(t, len(l.Layers), 1)
	for _, f := range l.Files {
		require.Equal(t, 0, f.Layer, f.Path)
	}
	for i := 1; i < len(l.Layers); i++ {
		require.Empty(t, l.Layers[i].Paths)
	}
	require.Empty(t, l.Inventory.Ecosystem, "nothing is read past the budget")
}

func TestLayout_LayerTarHoldsTheRecordedFiles(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	layouts, err := c.Layouts()
	require.NoError(t, err)
	for _, l := range layouts {
		raw, err := l.LayerTar(0)
		require.NoError(t, err)
		names := map[string]bool{}
		tr := tar.NewReader(bytes.NewReader(raw))
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)
			names[hdr.Name] = true
		}
		for _, f := range l.Files {
			require.True(t, names[f.Path], "%s: %s", l.Name, f.Path)
		}
		for _, link := range l.Symlinks {
			require.True(t, names[link.Path], "%s: %s", l.Name, link.Path)
		}
	}
}
