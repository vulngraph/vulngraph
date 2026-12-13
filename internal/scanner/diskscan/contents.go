package diskscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

// Walk bounds. They are far above a real server's file tree and exist so a
// hostile filesystem (a loop of directories, millions of entries) cannot hold
// the scanner: a bound reached makes the scan incomplete, never clean.
const (
	maxContentDepth = 32
	maxContentDirs  = 200_000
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
}

// scanContents walks raw from the root, feeding each regular file to a session
// of sc. It never follows a symlink and never leaves the filesystem.
func scanContents(ctx context.Context, raw RawFS, sc *contentscan.Scanner) ContentResult {
	z := sc.Start()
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
				if contentSkipDirs[p] || strings.Contains(p, "/node_modules/") {
					continue
				}
				if d.depth+1 > maxContentDepth {
					z.Incomplete(fmt.Sprintf("directories nested deeper than %d", maxContentDepth))
					continue
				}
				stack = append(stack, dir{k.ino, p, d.depth + 1})
			case modeReg:
				if err := z.File(p, size, &inodeReader{ctx: ctx, raw: raw, ino: k.ino, size: size}); err != nil {
					if z.Done() || ctx.Err() != nil {
						break kidsLoop
					}
				}
			}
		}
	}
	res := z.Result()
	return ContentResult{Hits: res.Hits, Complete: res.Complete, Reason: res.Reason, Files: res.Files}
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
