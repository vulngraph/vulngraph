package imagevuln

import (
	"archive/tar"
	"fmt"
	"slices"

	"github.com/vulngraph/vulngraph/internal/execpath"
)

// MaxExecutables caps how many executable paths one image's set holds: 65,536
// hashes, 512 KiB stored. A real image carries a few thousand. An image over
// the cap has an incomplete set, so drift detection is unknown for it.
const MaxExecutables = 1 << 16

// Executables is the set of executable paths in an image's merged filesystem,
// as sorted, unique execpath hashes. Complete is false when the set may be
// missing paths: the walk stopped early, the cap was reached, or the image
// view cannot list executables at all. An incomplete set can say a path is
// present, never that it is absent.
type Executables struct {
	Hashes   []uint64
	Complete bool
	// Reason is why the set is incomplete, "" when it is complete.
	Reason string
}

// ExecutableInventory is implemented by an image view that recorded the
// image's executables while reading it.
type ExecutableInventory interface {
	Executables() Executables
}

// executablesOf is the view's set, or an incomplete empty one when the view
// does not record executables (a mounted rootfs).
func executablesOf(root any) Executables {
	if e, ok := root.(ExecutableInventory); ok {
		return e.Executables()
	}
	return Executables{Reason: "this image source does not list executables"}
}

// execRecorder collects executable paths during the layer walk. A regular file
// with any execute bit, a symlink and a hardlink each count: exec resolves a
// link, and a sensor may report either name, so a link is recorded as present
// rather than risk calling its target drift.
type execRecorder struct {
	seen map[uint64]struct{}
	over bool
}

func newExecRecorder() *execRecorder { return &execRecorder{seen: map[uint64]struct{}{}} }

func (r *execRecorder) note(clean string, hdr *tar.Header) {
	switch hdr.Typeflag {
	case tar.TypeReg:
		if hdr.FileInfo().Mode()&0o111 == 0 {
			return
		}
	case tar.TypeSymlink, tar.TypeLink:
	default:
		return
	}
	p := execpath.Normalize("/" + clean)
	if p == "" {
		return
	}
	if len(r.seen) >= MaxExecutables {
		r.over = true
		return
	}
	r.seen[execpath.Hash(p)] = struct{}{}
}

// result is the recorded set; incomplete is the walk's own incomplete reason.
func (r *execRecorder) result(incomplete string) Executables {
	hashes := make([]uint64, 0, len(r.seen))
	for h := range r.seen {
		hashes = append(hashes, h)
	}
	slices.Sort(hashes)
	switch {
	case r.over:
		return Executables{Hashes: hashes, Reason: fmt.Sprintf("image has more than %d executable paths", MaxExecutables)}
	case incomplete != "":
		return Executables{Hashes: hashes, Reason: "image walk incomplete: " + incomplete}
	}
	return Executables{Hashes: hashes, Complete: true}
}
