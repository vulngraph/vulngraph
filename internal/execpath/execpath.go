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

// Ancestors returns the directories above p and above its merged-/usr twin,
// the root excluded. The image walk records symlinks, never directories, so
// an ancestor in an image's set is a directory symlink (/opt/app -> app-1.2,
// /usr/lib/jvm/default-java): a path through it names a file the set holds
// under the link target's name, which the set cannot resolve.
//
// The merged-/usr roots (/bin, /sbin, /lib, /lib64) are left out: on a
// merged-/usr image they ARE directory symlinks into /usr, and Variants
// already checks a path under one by its /usr twin. Counting them would leave
// every exec under /bin, /usr/bin and the library directories without a
// verdict on such an image.
func Ancestors(p string) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range mergedDirs {
		seen[strings.TrimSuffix(d, "/")] = true
	}
	for _, v := range Variants(p) {
		for dir := path.Dir(v); dir != "/" && dir != "."; dir = path.Dir(dir) {
			if !seen[dir] {
				seen[dir] = true
				out = append(out, dir)
			}
		}
	}
	return out
}

// Fileless reports whether p names an executable with no file in any
// filesystem: an anonymous memory file (memfd_create) or a descriptor,
// /dev/fd/N or /proc/<pid>/fd/N. Such an exec cannot have come from the image.
func Fileless(p string) bool {
	if strings.HasPrefix(p, "memfd:") || strings.HasPrefix(p, "/memfd:") || strings.HasPrefix(p, "/dev/fd/") {
		return true
	}
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return false
	}
	_, sub, ok := strings.Cut(rest, "/")
	return ok && strings.HasPrefix(sub, "fd/")
}

// Unresolved reports whether p is a /proc path other than a descriptor:
// /proc/self/exe or /proc/<pid>/exe is a link to some process's own binary,
// which may well be in the image, and the path does not say which file it is.
func Unresolved(p string) bool { return strings.HasPrefix(p, "/proc/") && !Fileless(p) }
