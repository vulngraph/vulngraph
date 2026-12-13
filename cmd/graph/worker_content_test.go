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

// MALWARE_RULES_FILE follows the same rule as the hash list: a rule file that
// is missing, malformed or uses a construct the subset lacks does not stop the
// worker, and every scan reports itself incomplete.
func TestContentScanner_MalwareRulesFile(t *testing.T) {
	env := func(path string) func(string) string {
		return func(k string) string {
			switch k {
			case "IMAGE_CONTENT_SCAN":
				return "on"
			case "MALWARE_RULES_FILE":
				return path
			}
			return ""
		}
	}
	dir := t.TempDir()
	unsupported := filepath.Join(dir, "pe.yar")
	require.NoError(t, os.WriteFile(unsupported, []byte(`import "pe" rule r { condition: pe.is_dll }`), 0o600))
	for _, path := range []string{"/nonexistent/rules.yar", unsupported} {
		s, err := imageContentScanner(t.Context(), env(path))
		require.NoError(t, err, path)
		res := s.Start().Result()
		require.False(t, res.Complete, path)
		require.Contains(t, res.Reason, "MALWARE_RULES_FILE")
	}

	good := filepath.Join(dir, "good.yar")
	require.NoError(t, os.WriteFile(good, []byte(`rule m { strings: $a = "MARK" condition: $a }`), 0o600))
	s, err := imageContentScanner(t.Context(), env(good))
	require.NoError(t, err)
	z := s.Start()
	require.NoError(t, z.File("/bin/x", 4, strings.NewReader("MARK")))
	res := z.Result()
	require.True(t, res.Complete)
	require.Len(t, res.Hits, 1)
	require.Equal(t, "yara:m", res.Hits[0].Rule)
}
