// Package execpath is the one definition, shared by the image layer walk and
// the runtime drift check, of how an executable's path is normalised and
// hashed. Both sides must agree byte for byte, or every exec reads as drift.
package execpath

import (
	"hash/fnv"
	"path"
	"strings"
)

// Normalize returns the absolute, cleaned form of p, or "" when p is not an
// absolute path (a bare command name, an empty string).
func Normalize(p string) string {
	p = strings.TrimSuffix(p, " (deleted)")
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return path.Clean(p)
}

// Hash is the FNV-1a 64-bit hash of the normalised path. An image's
// executables are stored as these hashes; 64 bits make an accidental
// collision across one image's few thousand paths negligible.
func Hash(p string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(p))
	return h.Sum64()
}

// mergedDirs are the directories a merged-/usr image (Debian 12, Fedora, …)
// links into /usr. The same binary is reachable, and may be reported, under
// either name.
var mergedDirs = []string{"/bin/", "/sbin/", "/lib/", "/lib64/"}

// Variants returns the normalised path and its merged-/usr twin, if it has
// one: "/bin/sh" and "/usr/bin/sh". A runtime path is in the image when any
// variant is.
func Variants(p string) []string {
	p = Normalize(p)
	if p == "" {
		return nil
	}
	out := []string{p}
	for _, d := range mergedDirs {
		if rest, ok := strings.CutPrefix(p, d); ok {
			return append(out, "/usr"+d+rest)
		}
		if rest, ok := strings.CutPrefix(p, "/usr"+d); ok {
			return append(out, d+rest)
		}
	}
	return out
}

// Fileless reports whether p names an executable with no file in any
// filesystem: an anonymous memory file (memfd_create) or a descriptor
// reached through /proc or /dev/fd. Such an exec cannot have come from the
// image.
func Fileless(p string) bool {
	return strings.HasPrefix(p, "memfd:") || strings.HasPrefix(p, "/memfd:") ||
		strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/dev/fd/")
}
