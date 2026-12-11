package execpath

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/bash":         "/usr/bin/bash",
		"/usr/bin/../bin//bash": "/usr/bin/bash",
		"/tmp/x (deleted)":      "/tmp/x",
		"bash":                  "",
		"":                      "",
		"./run.sh":              "",
	} {
		require.Equal(t, want, Normalize(in), in)
	}
}

func TestVariants(t *testing.T) {
	require.Equal(t, []string{"/bin/sh", "/usr/bin/sh"}, Variants("/bin/sh"))
	require.Equal(t, []string{"/usr/sbin/nginx", "/sbin/nginx"}, Variants("/usr/sbin/nginx"))
	require.Equal(t, []string{"/app/server"}, Variants("/app/server"))
	require.Nil(t, Variants("sh"))
}

func TestHashIsStable(t *testing.T) {
	require.Equal(t, Hash("/usr/bin/bash"), Hash("/usr/bin/bash"))
	require.NotEqual(t, Hash("/usr/bin/bash"), Hash("/usr/bin/sh"))
	// Pinned: the image walk stores this value and the runtime check recomputes
	// it; a change here silently turns every exec into drift.
	require.Equal(t, uint64(0x17d8714fb8e8fcd9), Hash("/usr/bin/bash"), "update only together with a stored-data migration")
}

func TestFileless(t *testing.T) {
	for _, p := range []string{"memfd:payload", "/memfd:x (deleted)", "/proc/self/fd/3", "/proc/1234/fd/7", "/dev/fd/4"} {
		require.True(t, Fileless(p), p)
		require.False(t, Unresolved(p), p)
	}
	// A /proc exe link names some process's own binary: not fileless, and
	// not a path the image set can answer for.
	for _, p := range []string{"/proc/self/exe", "/proc/1234/exe", "/proc/1/root/usr/bin/x", "/proc/fd"} {
		require.False(t, Fileless(p), p)
		require.True(t, Unresolved(p), p)
	}
	require.False(t, Fileless("/usr/bin/bash"))
	require.False(t, Unresolved("/usr/bin/bash"))
}

func TestAncestors(t *testing.T) {
	require.Equal(t, []string{"/opt/app/bin", "/opt/app", "/opt"}, Ancestors("/opt/app/bin/server"))
	require.Equal(t, []string{"/usr/bin", "/usr"}, Ancestors("/bin/sh"), "the merged-/usr roots are Variants' to resolve")
	require.Equal(t, []string{"/usr/lib/x", "/usr/lib", "/usr", "/lib/x"}, Ancestors("/usr/lib/x/evil"))
	require.Empty(t, Ancestors("/init"))
	require.Nil(t, Ancestors("sh"))
}
