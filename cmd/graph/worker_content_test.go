package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// IMAGE_CONTENT_SCAN is off by default; a typo or an unreadable malware list
// stops the worker rather than scan as if the list were empty.
func TestImageContentScanner(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	s, err := imageContentScanner(env(nil))
	require.NoError(t, err)
	require.Nil(t, s)
	_, err = imageContentScanner(env(map[string]string{"IMAGE_CONTENT_SCAN": "yes please"}))
	require.Error(t, err)
	s, err = imageContentScanner(env(map[string]string{"IMAGE_CONTENT_SCAN": "on"}))
	require.NoError(t, err)
	require.NotNil(t, s)
	_, err = imageContentScanner(env(map[string]string{"IMAGE_CONTENT_SCAN": "on", "IMAGE_MALWARE_SHA256_FILE": "/nonexistent/list"}))
	require.Error(t, err)

	list := filepath.Join(t.TempDir(), "malware.txt")
	require.NoError(t, os.WriteFile(list, []byte(strings.Repeat("ab", 32)+" sample\n"), 0o600))
	s, err = imageContentScanner(env(map[string]string{"IMAGE_CONTENT_SCAN": "on", "IMAGE_MALWARE_SHA256_FILE": list}))
	require.NoError(t, err)
	require.NotNil(t, s)
}
