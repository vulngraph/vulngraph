package corpus

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
)

// ImagesDir holds one directory per recorded image layout: layout.json and
// the package-database files it lists. No layer blob is kept.
const ImagesDir = "images"

// Layout is one image's layer list and the OS package databases and
// os-release its layers carry, recorded by cmd/image-layout-record from a
// public base image. Layers run oldest (the base) first, as in the manifest.
type Layout struct {
	Name     string `json:"name"`
	Image    string `json:"image"`
	Digest   string `json:"digest"`
	Platform string `json:"platform"`
	Recorded string `json:"recorded"`
	License  string `json:"license"`
	Origin   string `json:"origin"`
	// DerivedFrom names the recorded layout a synthetic one was built from.
	DerivedFrom string  `json:"derived_from,omitempty"`
	Note        string  `json:"note,omitempty"`
	Layers      []Layer `json:"layers"`
	Files       []File  `json:"files"`
	// Symlinks are the links among the recorded paths (etc/os-release →
	// ../usr/lib/os-release on Debian and Ubuntu), as their layer records them.
	Symlinks []Symlink `json:"symlinks,omitempty"`
	// Inventory is what pkginventory.InventoryPackages read from Files at
	// record time; a replay of the layout must read the same.
	Inventory Inventory `json:"inventory"`
	// ExceedsStreamBudget marks a layout whose base layer is larger than the
	// image reader's default stream budget (4 GiB): a walk stops before it,
	// so os-release and the package database are never read.
	ExceedsStreamBudget bool `json:"exceeds_stream_budget,omitempty"`
}

// Layer is one manifest layer: its size and the recorded files it holds.
type Layer struct {
	Digest            string   `json:"digest"`
	MediaType         string   `json:"media_type"`
	CompressedBytes   int64    `json:"compressed_bytes"`
	UncompressedBytes int64    `json:"uncompressed_bytes"`
	Paths             []string `json:"paths,omitempty"`
}

// File is one recorded file: Path in the image, the layer it came from, and
// where it is stored. Encoding "gzip" means Stored is gzipped; Trimmed says
// what was removed from the original.
type File struct {
	Path     string `json:"path"`
	Layer    int    `json:"layer"`
	Stored   string `json:"stored"`
	Encoding string `json:"encoding,omitempty"`
	Trimmed  string `json:"trimmed,omitempty"`
}

// Symlink is one recorded symbolic link.
type Symlink struct {
	Path   string `json:"path"`
	Target string `json:"target"`
	Layer  int    `json:"layer"`
}

// Inventory is the package read a layout's files produce.
type Inventory struct {
	Ecosystem string `json:"ecosystem"`
	Packages  int    `json:"packages"`
	OSGap     string `json:"os_gap,omitempty"`
}

// Layouts reads every recorded image layout, sorted by name.
func (c *Corpus) Layouts() ([]Layout, error) {
	return LoadLayouts(recorded)
}

// LoadLayouts reads the layouts under fsys's ImagesDir.
func LoadLayouts(fsys fs.FS) ([]Layout, error) {
	entries, err := fs.ReadDir(fsys, ImagesDir)
	if err != nil {
		return nil, fmt.Errorf("LoadLayouts: %w", err)
	}
	var out []Layout
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := fs.ReadFile(fsys, path.Join(ImagesDir, e.Name(), "layout.json"))
		if err != nil {
			return nil, fmt.Errorf("LoadLayouts: %w", err)
		}
		var l Layout
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, fmt.Errorf("LoadLayouts: %s: %w", e.Name(), err)
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ReadFiles returns the layout's recorded files by image path, decoded.
func (l Layout) ReadFiles() (map[string][]byte, error) {
	return l.readFiles(recorded)
}

func (l Layout) readFiles(fsys fs.FS) (map[string][]byte, error) {
	dir := l.Name
	if l.DerivedFrom != "" {
		dir = l.DerivedFrom
	}
	out := make(map[string][]byte, len(l.Files))
	for _, f := range l.Files {
		data, err := fs.ReadFile(fsys, path.Join(ImagesDir, dir, f.Stored))
		if err != nil {
			return nil, fmt.Errorf("ReadFiles: %w", err)
		}
		if f.Encoding == "gzip" {
			zr, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("ReadFiles: %s: %w", f.Path, err)
			}
			if data, err = io.ReadAll(zr); err != nil {
				return nil, fmt.Errorf("ReadFiles: %s: %w", f.Path, err)
			}
		}
		out[f.Path] = data
	}
	return out, nil
}

// LayerTar is layer i rebuilt as an uncompressed tar of its recorded files
// and symlinks: what an image reader needs to find there, without the rest
// of the layer. Its size is not the recorded UncompressedBytes; a replay of
// a budget limit sets the reader's budget against the rebuilt sizes.
func (l Layout) LayerTar(i int) ([]byte, error) {
	files, err := l.ReadFiles()
	if err != nil {
		return nil, fmt.Errorf("LayerTar: %w", err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range l.Files {
		if f.Layer != i {
			continue
		}
		hdr := &tar.Header{Name: f.Path, Mode: 0o644, Size: int64(len(files[f.Path])), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("LayerTar: %w", err)
		}
		if _, err := tw.Write(files[f.Path]); err != nil {
			return nil, fmt.Errorf("LayerTar: %w", err)
		}
	}
	for _, link := range l.Symlinks {
		if link.Layer != i {
			continue
		}
		hdr := &tar.Header{Name: link.Path, Linkname: link.Target, Mode: 0o777, Typeflag: tar.TypeSymlink}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("LayerTar: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("LayerTar: %w", err)
	}
	return buf.Bytes(), nil
}
