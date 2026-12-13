package diskscan

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/internal/scanner/diskscan/disktest"
)

func scanWithContents(t *testing.T, img []byte, sc *contentscan.Scanner) DiskResult {
	t.Helper()
	res, err := ScanDisk(context.Background(), &disktest.Mem{Data: img}, Limits{Contents: sc})
	require.NoError(t, err)
	return res
}

// A secret in a home directory is found by its rule, path and fingerprint; the
// same text under a system binary tree or a skipped doc path is not looked at.
func TestScanDisk_ContentsFindsSecretsAndSkipsSystemTrees(t *testing.T) {
	ghp := "ghp_" + strings.Repeat("a1B2", 9)
	e := debianRoot(t)
	e.WriteFile("home/deploy/.config/ci.env", []byte("TOKEN="+ghp+"\n"))
	e.WriteFile("usr/bin/tool", []byte("TOKEN="+ghp+"\n"))
	e.WriteFile("opt/app/readme.txt", []byte("nothing here\n"))

	res := scanWithContents(t, e.Bytes(), contentscan.New(contentscan.Limits{}, nil))
	require.True(t, res.InventoryKnown)
	require.NotNil(t, res.Contents)
	assert.True(t, res.Contents.Complete, res.Contents.Reason)
	require.Len(t, res.Contents.Hits, 1)
	h := res.Contents.Hits[0]
	assert.Equal(t, "/home/deploy/.config/ci.env", h.Path)
	assert.NotContains(t, h.Fingerprint, ghp)
	assert.Equal(t, 16, len(h.Fingerprint))
}

// Without a scanner the contents are unknown (nil), never an empty clean result.
func TestScanDisk_ContentsNotRequestedIsUnknown(t *testing.T) {
	res := scanWithContents(t, debianRoot(t).Bytes(), nil)
	require.True(t, res.InventoryKnown)
	assert.Nil(t, res.Contents)
}

// A bound reached makes the scan incomplete, so no hit list reads as "none".
func TestScanDisk_ContentsOverFileBoundIsIncomplete(t *testing.T) {
	e := debianRoot(t)
	for _, n := range []string{"home/a/1", "home/a/2", "home/a/3"} {
		e.WriteFile(n, []byte("x\n"))
	}
	res := scanWithContents(t, e.Bytes(), contentscan.New(contentscan.Limits{MaxFiles: 2}, nil))
	require.NotNil(t, res.Contents)
	assert.False(t, res.Contents.Complete)
	assert.NotEmpty(t, res.Contents.Reason)
}

// A known-malware hash in a file is reported with the file's full SHA-256.
func TestScanDisk_ContentsMatchesMalwareHash(t *testing.T) {
	body := []byte("not really malware\n")
	e := debianRoot(t)
	e.WriteFile("tmp/dropper", body)
	sc := contentscan.New(contentscan.Limits{}, map[[32]byte]string{sha256Of(body): "TestFamily"})
	res := scanWithContents(t, e.Bytes(), sc)
	require.NotNil(t, res.Contents)
	require.Len(t, res.Contents.Hits, 1)
	assert.Equal(t, contentscan.KindMalware, res.Contents.Hits[0].Kind)
	assert.Equal(t, "/tmp/dropper", res.Contents.Hits[0].Path)
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }
