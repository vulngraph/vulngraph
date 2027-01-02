package pkginventory

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestNodeRuntimeHeaderAndBinary(t *testing.T) {
	header := "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 14\n#define NODE_PATCH_VERSION 0\n"
	p := "usr/local/include/node/node_version.h"
	kind := ClassifyManifest(p, fileMode, int64(len(header)))
	require.True(t, kind.IsLanguage())
	got, err := ParseManifest(kind, p, []byte(header))
	require.NoError(t, err)
	require.Equal(t, []InstalledPackage{{Ecosystem: "Node.js", Name: "node", Version: "24.14.0", Source: p}}, got)
	require.Equal(t, "pkg:generic/nodejs/node@24.14.0", PURL(got[0]))

	binary := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 1<<20)...)
	binary = append(binary, []byte("\x00node.js/v24.14.0\x00")...)
	root := fstest.MapFS{p: {Data: []byte(header)}, "usr/local/bin/node": {Data: binary, Mode: execMode}}
	inv := InventoryPackages(context.Background(), root)
	require.Empty(t, inv.LanguageGap)
	require.Equal(t, got, inv.Packages)
	delete(root, p)
	inv = InventoryPackages(context.Background(), root)
	require.Len(t, inv.Packages, 1)
	require.Equal(t, "24.14.0", inv.Packages[0].Version)
}
