package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// IMAGE_CONTENT_SCAN is off by default and a typo stops the worker. An
// unreadable or malformed malware list does not: matching is off and every
// image's scan reports itself incomplete, so none reads as malware-free.
func TestImageContentScanner(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	s, err := imageContentScanner(t.Context(), env(nil))
	require.NoError(t, err)
	require.Nil(t, s)
	_, err = imageContentScanner(t.Context(), env(map[string]string{"IMAGE_CONTENT_SCAN": "yes please"}))
	require.Error(t, err)
	s, err = imageContentScanner(t.Context(), env(map[string]string{"IMAGE_CONTENT_SCAN": "on"}))
	require.NoError(t, err)
	require.NotNil(t, s)
	bad := filepath.Join(t.TempDir(), "bad.txt")
	require.NoError(t, os.WriteFile(bad, []byte("not a hash\n"), 0o600))
	for _, path := range []string{"/nonexistent/list", bad} {
		s, err = imageContentScanner(t.Context(), env(map[string]string{"IMAGE_CONTENT_SCAN": "on", "IMAGE_MALWARE_SHA256_FILE": path}))
		require.NoError(t, err, path)
		res := s.Start().Result()
		require.False(t, res.Complete, "malware not matched is an incomplete scan, never a clean one")
		require.Contains(t, res.Reason, "IMAGE_MALWARE_SHA256_FILE")
		require.False(t, res.MalwareListed)
	}

	list := filepath.Join(t.TempDir(), "malware.txt")
	require.NoError(t, os.WriteFile(list, []byte(strings.Repeat("ab", 32)+" sample\n"), 0o600))
	s, err = imageContentScanner(t.Context(), env(map[string]string{"IMAGE_CONTENT_SCAN": "on", "IMAGE_MALWARE_SHA256_FILE": list}))
	require.NoError(t, err)
	require.NotNil(t, s)
}
