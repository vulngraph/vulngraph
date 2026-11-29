package pkginventory

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/klauspost/compress/zstd"
)

// chiselManifestPath is where an Ubuntu Chiseled image built with the
// base-files_chisel slice records what chisel installed. A chiseled image has
// no dpkg status database at all, so without this its Ubuntu packages are
// invisible: the manifest is the only inventory there is.
const chiselManifestPath = "var/lib/chisel/manifest.wall"

// maxChiselManifestBytes caps the DECOMPRESSED manifest. It lists every path
// chisel wrote as well as the packages, so it is larger than a dpkg status
// file of the same image, but a few MiB at most; the cap stops a zstd bomb.
const maxChiselManifestBytes = 64 << 20

// chiselPackages reads the chisel manifest: a zstd-compressed jsonwall, one
// JSON object per line, of which the {"kind":"package"} entries name the
// installed Debian packages. The manifest carries no source package, so the
// packages it yields have none, and OSCVEGap reports the Ubuntu advisories —
// which are keyed by source package — as not fully matchable.
//
// A failed read preserves observed packages and reports an OS coverage gap.
func chiselPackages(root fs.FS, ecosystem string) ([]InstalledPackage, error) {
	f, err := root.Open(chiselManifestPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read chisel manifest: %w", err)
	}
	defer func() { _ = f.Close() }()

	dec, err := zstd.NewReader(f, zstd.WithDecoderMaxMemory(maxChiselManifestBytes), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("decode chisel manifest: %w", err)
	}
	defer dec.Close()

	var out []InstalledPackage
	limited := &io.LimitedReader{R: dec, N: maxChiselManifestBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var e struct {
			Kind    string `json:"kind"`
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, fmt.Errorf("parse chisel manifest: %w", err)
		}
		if e.Kind != "package" {
			continue
		}
		if e.Name == "" || e.Version == "" {
			return out, fmt.Errorf("parse chisel manifest: package missing identity")
		}
		out = append(out, InstalledPackage{Ecosystem: ecosystem, Name: e.Name, Version: e.Version, Source: chiselManifestPath})
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("read chisel manifest: %w", err)
	}
	if limited.N == 0 {
		return out, fmt.Errorf("chisel manifest exceeds %d bytes", maxChiselManifestBytes)
	}
	return out, nil
}
