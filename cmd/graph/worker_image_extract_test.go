package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

func TestImageExtractFingerprintChangesWithConfiguration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rules")
	require.NoError(t, os.WriteFile(file, []byte("one"), 0o600))
	env := map[string]string{"IMAGE_CONTENT_SCAN": "on", "MALWARE_RULES_FILE": file}
	getenv := func(key string) string { return env[key] }
	first, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	same, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	require.Equal(t, first, same)
	require.NoError(t, os.WriteFile(file, []byte("two"), 0o600))
	changed, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	require.NotEqual(t, first, changed)
	stream, err := imageExtractFingerprint(getenv, 124)
	require.NoError(t, err)
	require.NotEqual(t, changed, stream)
	env["IMAGE_CONTENT_SCAN"] = "off"
	off, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	require.NotEqual(t, changed, off)
	env["IMAGE_CONTENT_SCAN"] = "on"
	hashes := filepath.Join(t.TempDir(), "hashes")
	require.NoError(t, os.WriteFile(hashes, []byte("one"), 0o600))
	env["IMAGE_MALWARE_SHA256_FILE"] = hashes
	withHashes, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	require.NotEqual(t, changed, withHashes)
	require.NoError(t, os.WriteFile(hashes, []byte("two"), 0o600))
	updatedHashes, err := imageExtractFingerprint(getenv, 123)
	require.NoError(t, err)
	require.NotEqual(t, withHashes, updatedHashes)
	env["IMAGE_MALWARE_SHA256_FILE"] = filepath.Join(t.TempDir(), "missing")
	_, err = imageExtractFingerprint(getenv, 123)
	require.Error(t, err)
}

func TestImageContentReadyForCache(t *testing.T) {
	require.True(t, imageContentReadyForCache(nil))
	require.True(t, imageContentReadyForCache(contentscan.New(contentscan.Limits{}, nil)))
	require.False(t, imageContentReadyForCache(contentscan.New(contentscan.Limits{}, nil).WithMalwareUnavailable("unavailable")))
	require.False(t, imageContentReadyForCache(contentscan.New(contentscan.Limits{}, nil).WithRulesUnavailable("unavailable")))
}
