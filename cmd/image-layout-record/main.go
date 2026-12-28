// Command image-layout-record records the image layouts in
// internal/invariants/corpus/images from public base images. It is run by
// hand and never in CI. It pulls each image's manifest and layers anonymously
// (linux/amd64), keeps the layer list with each layer's sizes and the OS
// package-database files pkginventory reads (os-release, dpkg status, rpmdb),
// and discards the layer blobs. A dpkg status is trimmed to the four fields
// the parser reads, and an rpmdb.sqlite to its Packages table with each
// header holding only the identity tags (this step needs the sqlite3
// command-line tool). The kept files are then read back with
// pkginventory.InventoryPackages, and the result is recorded with the layout.
//
//	go run ./cmd/image-layout-record -out internal/invariants/corpus/images
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing/fstest"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// overBudget is the base-layer size the derived layout declares: past the
// image reader's default 4 GiB stream budget (imagevuln defaultMaxStreamBytes).
const overBudget = 4<<30 + 1<<20

type source struct{ slug, ref, license, origin string }

var images = []source{
	{"debian-12-slim", "docker.io/library/debian:12-slim",
		"Debian packages: DFSG-free licences, per package in /usr/share/doc/*/copyright; image: Docker Official Image",
		"https://hub.docker.com/_/debian"},
	{"debian-11-slim", "docker.io/library/debian:11-slim",
		"Debian packages: DFSG-free licences, per package in /usr/share/doc/*/copyright; image: Docker Official Image",
		"https://hub.docker.com/_/debian"},
	{"ubuntu-24.04", "docker.io/library/ubuntu:24.04",
		"Ubuntu packages: per package in /usr/share/doc/*/copyright; image: Docker Official Image, Canonical",
		"https://hub.docker.com/_/ubuntu"},
	{"ubi9-minimal", "registry.access.redhat.com/ubi9/ubi-minimal:latest",
		"Red Hat Universal Base Image EULA: freely redistributable (https://www.redhat.com/licenses/EULA_Red_Hat_Universal_Base_Image_English_20190422.pdf)",
		"https://catalog.redhat.com/software/containers/ubi9/ubi-minimal"},
}

func main() {
	out := flag.String("out", "internal/invariants/corpus/images", "layouts directory to write")
	flag.Parse()
	ctx := context.Background()
	if err := run(ctx, *out); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("image-layout-record failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, out string) error {
	recorded := time.Now().UTC().Format(time.DateOnly)
	transport := safenet.New(5 * time.Minute).Transport
	var debian12 *corpus.Layout
	for _, src := range images {
		l, files, err := record(ctx, src, transport, recorded)
		if err != nil {
			return fmt.Errorf("run: %s: %w", src.ref, err)
		}
		if err := write(filepath.Join(out, src.slug), l, files); err != nil {
			return fmt.Errorf("run: %w", err)
		}
		if src.slug == "debian-12-slim" {
			debian12 = &l
		}
		log.FromContext(ctx).Info().Str("image", src.ref).Int("layers", len(l.Layers)).
			Int("packages", l.Inventory.Packages).Msg("layout recorded")
	}
	if debian12 == nil {
		return errors.New("run: debian-12-slim was not recorded")
	}
	return write(filepath.Join(out, "debian-12-slim-oversized-base"), oversized(*debian12), nil)
}

// oversized is debian-12-slim with its base layer declared past the stream
// budget and an application layer above it holding no package database. A
// reader walking newest-first spends the budget before the base layer, so it
// never reads os-release or dpkg status: the image's packages are unknown.
func oversized(base corpus.Layout) corpus.Layout {
	l := base
	l.Name, l.DerivedFrom = "debian-12-slim-oversized-base", base.Name
	l.Note = "Synthetic: the debian-12-slim layout with its base layer's uncompressed size set past the image reader's 4 GiB stream budget, under a placeholder application layer. Replay it with the reader's stream budget below the rebuilt base layer's size."
	l.Layers = append(slices.Clone(base.Layers), corpus.Layer{
		Digest: "sha256:" + strings.Repeat("a", 64), MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
		CompressedBytes: 512, UncompressedBytes: 10240,
	})
	l.Layers[0].UncompressedBytes = overBudget
	l.ExceedsStreamBudget = true
	l.Inventory = corpus.Inventory{}
	return l
}

func record(ctx context.Context, src source, transport http.RoundTripper, recorded string) (corpus.Layout, map[string][]byte, error) {
	ref, err := name.ParseReference(src.ref)
	if err != nil {
		return corpus.Layout{}, nil, err
	}
	img, err := remote.Image(ref, remote.WithContext(ctx), remote.WithTransport(transport),
		remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}))
	if err != nil {
		return corpus.Layout{}, nil, err
	}
	digest, err := img.Digest()
	if err != nil {
		return corpus.Layout{}, nil, err
	}
	layers, err := img.Layers()
	if err != nil {
		return corpus.Layout{}, nil, err
	}
	l := corpus.Layout{Name: src.slug, Image: src.ref, Digest: digest.String(), Platform: "linux/amd64",
		Recorded: recorded, License: src.license, Origin: src.origin}
	files := map[string][]byte{}
	for i, layer := range layers {
		rec, found, links, err := readLayer(layer)
		if err != nil {
			return corpus.Layout{}, nil, fmt.Errorf("layer %d: %w", i, err)
		}
		for p, data := range found {
			// Layers are oldest first here, so a later layer's copy replaces.
			files[p] = data
			l.Files = slices.DeleteFunc(l.Files, func(f corpus.File) bool { return f.Path == p })
			l.Files = append(l.Files, corpus.File{Path: p, Layer: i})
			rec.Paths = append(rec.Paths, p)
		}
		for p, target := range links {
			l.Symlinks = append(l.Symlinks, corpus.Symlink{Path: p, Target: target, Layer: i})
		}
		slices.Sort(rec.Paths)
		l.Layers = append(l.Layers, rec)
	}
	slices.SortFunc(l.Files, func(a, b corpus.File) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(l.Symlinks, func(a, b corpus.Symlink) int { return strings.Compare(a.Path, b.Path) })
	_, before := inventory(ctx, l, files)
	for i, f := range l.Files {
		l.Files[i].Stored = path.Join("files", f.Path)
		switch {
		case strings.Contains(f.Path, "dpkg/status"):
			files[f.Path] = trimDpkg(files[f.Path])
			l.Files[i].Trimmed = "every field but Package, Version, Source and Status"
		case strings.HasSuffix(f.Path, "rpm/rpmdb.sqlite"):
			if files[f.Path], err = trimRPMDB(ctx, files[f.Path]); err != nil {
				return corpus.Layout{}, nil, err
			}
			l.Files[i].Stored += ".gz"
			l.Files[i].Encoding = "gzip"
			l.Files[i].Trimmed = "index tables, and every header tag but NAME, VERSION, RELEASE, EPOCH, ARCH and SOURCERPM"
		}
	}
	var after []pkginventory.InstalledPackage
	l.Inventory, after = inventory(ctx, l, files)
	if l.Inventory.Packages == 0 {
		return corpus.Layout{}, nil, errors.New("pkginventory read no packages from the recorded files")
	}
	if !reflect.DeepEqual(before, after) {
		return corpus.Layout{}, nil, fmt.Errorf("pkginventory reads the trimmed files differently from the originals: %d packages before, %d after; first: %+v / %+v",
			len(before), len(after), first(before), first(after))
	}
	return l, files, nil
}

// wanted is every fixed path pkginventory reads for the OS, and the
// distroless status.d directory.
func wanted(p string) bool {
	if strings.HasPrefix(p, "var/lib/dpkg/status.d/") {
		return true
	}
	if p == "package-lock.json" || p == "requirements.txt" {
		return false
	}
	return slices.Contains(pkginventory.PackageManifestPaths(), p)
}

// readLayer streams one layer, counting its bytes and keeping wanted files
// and the symlinks among wanted paths.
func readLayer(layer v1.Layer) (corpus.Layer, map[string][]byte, map[string]string, error) {
	var rec corpus.Layer
	d, err := layer.Digest()
	if err != nil {
		return rec, nil, nil, err
	}
	mt, err := layer.MediaType()
	if err != nil {
		return rec, nil, nil, err
	}
	size, err := layer.Size()
	if err != nil {
		return rec, nil, nil, err
	}
	rec.Digest, rec.MediaType, rec.CompressedBytes = d.String(), string(mt), size
	rc, err := layer.Uncompressed()
	if err != nil {
		return rec, nil, nil, err
	}
	defer func() { _ = rc.Close() }()
	counted := &counter{r: rc}
	tr := tar.NewReader(counted)
	found, links := map[string][]byte{}, map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rec, nil, nil, err
		}
		if strings.ContainsRune(hdr.Name, '\\') || slices.Contains(strings.Split(hdr.Name, "/"), "..") {
			continue
		}
		p := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if !wanted(p) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			links[p] = hdr.Linkname
		case tar.TypeReg:
			data, err := io.ReadAll(io.LimitReader(tr, 256<<20))
			if err != nil {
				return rec, nil, nil, err
			}
			found[p] = data
		}
	}
	_, _ = io.Copy(io.Discard, counted)
	rec.UncompressedBytes = counted.n
	return rec, found, links, nil
}

type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func first(pkgs []pkginventory.InstalledPackage) any {
	if len(pkgs) == 0 {
		return nil
	}
	return pkgs[0]
}

func trimDpkg(status []byte) []byte {
	var b bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(status))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		key, _, _ := strings.Cut(line, ":")
		if line == "" || key == "Package" || key == "Version" || key == "Source" || key == "Status" {
			b.WriteString(line + "\n")
		}
	}
	return b.Bytes()
}

// inventory reads the recorded files the way the image scanner does, with
// symlinked os-release resolved to its target.
func inventory(ctx context.Context, l corpus.Layout, files map[string][]byte) (corpus.Inventory, []pkginventory.InstalledPackage) {
	root := fstest.MapFS{}
	for p, data := range files {
		root[p] = &fstest.MapFile{Data: data}
	}
	for _, link := range l.Symlinks {
		target := path.Clean(path.Join(path.Dir(link.Path), link.Target))
		if data, ok := files[strings.TrimPrefix(target, "/")]; ok {
			root[link.Path] = &fstest.MapFile{Data: data}
		}
	}
	inv := pkginventory.InventoryPackages(ctx, root)
	out := corpus.Inventory{Packages: len(inv.Packages), OSGap: inv.OSGap}
	if len(inv.Packages) > 0 {
		out.Ecosystem = inv.Packages[0].Ecosystem
	}
	// Row order is the database's page order, which a rewrite changes.
	slices.SortFunc(inv.Packages, func(a, b pkginventory.InstalledPackage) int {
		return strings.Compare(a.Name+" "+a.Version, b.Name+" "+b.Version)
	})
	return out, inv.Packages
}

func write(dir string, l corpus.Layout, files map[string][]byte) error {
	for _, f := range l.Files {
		if files == nil {
			break // a derived layout stores no files of its own
		}
		data := files[f.Path]
		if f.Encoding == "gzip" {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(data)
			if err := zw.Close(); err != nil {
				return err
			}
			data = buf.Bytes()
		}
		dst := filepath.Join(dir, filepath.FromSlash(f.Stored))
		cleanDir := filepath.Clean(dir)
		if !strings.HasPrefix(dst, cleanDir+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe output path %q", dst)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "layout.json"), append(raw, '\n'), 0o644)
}
