package diskscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// Walk bounds. They are far above a real server's file tree and exist so a
// hostile filesystem (a loop of directories, millions of entries) cannot hold
// the scanner: a bound reached makes the scan incomplete, never clean.
const (
	maxContentDepth = 32
	maxContentDirs  = 200_000
	// maxLanguageManifest caps one language manifest read; maxLanguagePackages
	// caps the packages kept, and maxGoProbeBytes the executables read to look
	// for Go build info. Each makes the package list incomplete, never silent.
	maxLanguageManifest = 4 << 20
	maxLanguagePackages = 50_000
	maxGoProbeBytes     = 512 << 20
	maxGoBinaryBytes    = 256 << 20
)

// contentSkipDirs are top-level trees the content scan does not enter: kernel
// views, device nodes, the OS's own binaries and libraries, and package caches.
// Application code and configuration live elsewhere (etc, root, home, opt, srv,
// tmp, usr/local, var/www and the rest of var).
var contentSkipDirs = map[string]bool{
	"proc": true, "sys": true, "dev": true, "run": true, "boot": true, "lost+found": true,
	"bin": true, "sbin": true, "lib": true, "lib32": true, "lib64": true, "libx32": true,
	"usr/bin": true, "usr/sbin": true, "usr/lib": true, "usr/lib32": true, "usr/lib64": true,
	"usr/libexec": true, "usr/include": true, "usr/src": true,
	"var/cache": true, "var/log/journal": true,
	"var/lib/dpkg": true, "var/lib/rpm": true, "var/lib/apt": true, "var/lib/docker": true,
	"var/lib/containerd": true, "var/lib/snapd": true, "usr/lib/sysimage/rpm": true,
}

// ContentResult is what a walk of the root filesystem found. Hits carry the
// rule, path, line and a fingerprint, never a secret's value. When Complete is
// false the walk stopped early or skipped something (Reason says what), so Hits
// shows a secret is there and an empty list does not show none is.
type ContentResult struct {
	Hits     []contentscan.Hit
	Complete bool
	Reason   string
	Files    int
	// Packages are the language packages (npm, PyPI, RubyGems, Go) read from the
	// files walked; PackageGap says which a bound kept out, "" when none were.
	// Like Hits, a gap means the list shows what is installed, not all of it.
	Packages   []pkginventory.InstalledPackage
	PackageGap string
	// Images are the Docker images the disk holds (see docker.go); ImageGap says
	// which the list leaves out, "" when none.
	Images   []ContainerImage
	ImageGap string
}

// scanContents walks raw from the root, feeding each regular file to a session
// of sc. It never follows a symlink and never leaves the filesystem.
func scanContents(ctx context.Context, raw RawFS, sc *contentscan.Scanner) ContentResult {
	z := sc.Start()
	lang := &languageReader{ctx: ctx, raw: raw, goBudget: maxGoProbeBytes}
	type dir struct {
		ino   uint64
		path  string
		depth int
	}
	stack := []dir{{raw.Root(), "", 0}}
	dirs := 0
	for len(stack) > 0 && !z.Done() {
		if err := ctx.Err(); err != nil {
			z.Incomplete("the scan was cancelled")
			break
		}
		d := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if dirs++; dirs > maxContentDirs {
			z.Incomplete(fmt.Sprintf("more than %d directories", maxContentDirs))
			break
		}
		type entry struct {
			name string
			ino  uint64
		}
		var kids []entry
		err := raw.WalkDir(d.ino, func(name string, ino uint64) bool {
			if name != "." && name != ".." && name != "" {
				kids = append(kids, entry{name, ino})
			}
			return ctx.Err() != nil
		})
		if err != nil {
			z.Incomplete("a directory could not be listed")
			continue
		}
	kidsLoop:
		for _, k := range kids {
			p := k.name
			if d.path != "" {
				p = d.path + "/" + k.name
			}
			mode, size, err := raw.Stat(k.ino)
			if err != nil {
				z.Incomplete("a file could not be examined")
				continue
			}
			switch mode & modeFmt {
			case modeDir:
				if contentSkipDirs[p] {
					continue
				}
				if d.depth+1 > maxContentDepth {
					z.Incomplete(fmt.Sprintf("directories nested deeper than %d", maxContentDepth))
					continue
				}
				stack = append(stack, dir{k.ino, p, d.depth + 1})
			case modeReg:
				lang.read(p, k.ino, mode, size)
				// Installed npm trees are read for their package.json only: their
				// thousands of vendored files are not the workload's own secrets.
				if strings.Contains("/"+p, "/node_modules/") {
					continue
				}
				if err := z.File(p, size, &inodeReader{ctx: ctx, raw: raw, ino: k.ino, size: size}); err != nil {
					if z.Done() || ctx.Err() != nil {
						break kidsLoop
					}
				}
			}
		}
	}
	res := z.Result()
	pkgs, gap := lang.result()
	images, imageGap := readDockerImages(ctx, raw)
	return ContentResult{Hits: res.Hits, Complete: res.Complete, Reason: res.Reason, Files: res.Files, Packages: pkgs, PackageGap: gap, Images: images, ImageGap: imageGap}
}

// languageReader collects the language packages of the files the walk passes,
// using the image scanner's own manifest classifier and parsers, so a pattern
// added there is read here too.
type languageReader struct {
	ctx      context.Context
	raw      RawFS
	goBudget int64
	pkgs     []pkginventory.InstalledPackage
	seen     map[string]bool
	failures int
	first    string
	capped   bool
	goSpent  bool
}

func (l *languageReader) read(p string, ino uint64, mode uint32, size int64) {
	kind := pkginventory.ClassifyManifest(p, fs.FileMode(mode&0o777), size)
	if !kind.IsLanguage() {
		return
	}
	if kind == pkginventory.KindGoBinary {
		if l.goBudget < size {
			l.goSpent = true
			return
		}
		l.goBudget -= size
	} else if size > maxLanguageManifest {
		l.fail(p, fmt.Errorf("%d bytes is over the manifest cap", size))
		return
	}
	data, err := l.load(ino, size, kind)
	if err != nil {
		l.fail(p, err)
		return
	}
	got, err := pkginventory.ParseManifest(kind, p, data)
	if err != nil {
		l.fail(p, err)
	}
	for _, g := range got {
		key := pkginventory.PURL(g)
		if l.seen[key] {
			continue
		}
		if len(l.pkgs) >= maxLanguagePackages {
			l.capped = true
			return
		}
		if l.seen == nil {
			l.seen = map[string]bool{}
		}
		l.seen[key] = true
		l.pkgs = append(l.pkgs, g)
	}
}

// load reads a manifest; a Go candidate is read only when it starts with the
// ELF magic, so a large non-binary costs four bytes.
func (l *languageReader) load(ino uint64, size int64, kind pkginventory.ManifestKind) ([]byte, error) {
	r := &inodeReader{ctx: l.ctx, raw: l.raw, ino: ino, size: size}
	if kind != pkginventory.KindGoBinary {
		return io.ReadAll(r)
	}
	if size > maxGoBinaryBytes {
		return nil, nil
	}
	head := make([]byte, pkginventory.ELFPrefixLen)
	if _, err := io.ReadFull(r, head); err != nil || !pkginventory.IsELF(head) {
		return nil, nil
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return append(head, rest...), nil
}

func (l *languageReader) fail(p string, err error) {
	if l.failures == 0 {
		l.first = fmt.Sprintf("%s: %v", p, err)
	}
	l.failures++
}

func (l *languageReader) result() ([]pkginventory.InstalledPackage, string) {
	var notes []string
	if l.goSpent {
		notes = append(notes, fmt.Sprintf("the %d MiB Go build-info probe budget was spent; later Go binaries were not inventoried", maxGoProbeBytes>>20))
	}
	if l.capped {
		notes = append(notes, fmt.Sprintf("more than %d language packages; the rest were not kept", maxLanguagePackages))
	}
	if l.failures > 0 {
		notes = append(notes, fmt.Sprintf("%d language manifests could not be read; first: %s", l.failures, l.first))
	}
	return l.pkgs, strings.Join(notes, "; ")
}

// inodeReader reads one file's bytes from the raw filesystem.
type inodeReader struct {
	ctx  context.Context
	raw  RawFS
	ino  uint64
	size int64
	off  int64
}

func (r *inodeReader) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n := min(int64(len(p)), r.size-r.off)
	got, err := r.raw.ReadAt(r.ino, p[:n], r.off)
	r.off += int64(got)
	if err != nil && (!errors.Is(err, io.EOF) || int64(got) != n) {
		return got, err
	}
	return got, nil
}
