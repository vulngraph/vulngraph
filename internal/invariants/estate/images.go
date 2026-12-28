package estate

import (
	"context"
	"fmt"
	"io/fs"
	"testing/fstest"
)

// Image is one scripted container image.
type Image struct {
	Ref    string
	Digest string
	FS     fs.FS
}

// The scripted images' digests.
const (
	DigestDebian12 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	DigestDebian11 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	DigestPartial  = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// SharedZlib is the zlib version both Debian images install. The corpus
// records its Debian 12 advisories; Debian 11 has none at it, so a match
// across releases is a cross-image leak.
const SharedZlib = "1:1.2.13.dfsg-1"

func dpkg(pkgs ...[3]string) string {
	var s string
	for _, p := range pkgs {
		s += "Package: " + p[0] + "\nStatus: install ok installed\nVersion: " + p[1] + "\nArchitecture: amd64\nSource: " + p[2] + "\n\n"
	}
	return s
}

func osRelease(version, codename string) string {
	return "PRETTY_NAME=\"Debian GNU/Linux " + version + " (" + codename + ")\"\nID=debian\nVERSION_ID=\"" + version + "\"\nVERSION_CODENAME=" + codename + "\n"
}

// Images are the three images the estate runs: Debian 12, Debian 11
// sharing a zlib version with it, and an image whose base layer could not
// be read and which carries no os-release.
func Images() []Image {
	return []Image{
		{Ref: "registry.example.com/acme/api:1.0", Digest: DigestDebian12, FS: fstest.MapFS{
			"etc/os-release":      {Data: []byte(osRelease("12", "bookworm"))},
			"var/lib/dpkg/status": {Data: []byte(dpkg([3]string{"zlib1g", SharedZlib, "zlib"}, [3]string{"libssl3", "3.0.11-1~deb12u2", "openssl"}))},
		}},
		{Ref: "registry.example.com/acme/legacy:1.0", Digest: DigestDebian11, FS: fstest.MapFS{
			"etc/os-release":      {Data: []byte(osRelease("11", "bullseye"))},
			"var/lib/dpkg/status": {Data: []byte(dpkg([3]string{"zlib1g", SharedZlib, "zlib"}, [3]string{"libssl1.1", "1.1.1w-0+deb11u1", "openssl"}))},
		}},
		{Ref: "registry.example.com/acme/partial:1.0", Digest: DigestPartial, FS: partialFS{fstest.MapFS{
			"var/lib/dpkg/status": {Data: []byte(dpkg([3]string{"zlib1g", SharedZlib, "zlib"}))},
		}}},
	}
}

// partialFS is an image whose base layer could not be read: the scanner sees
// what was read and is told the rest was not (imagevuln.PartialInventory).
type partialFS struct{ fstest.MapFS }

func (partialFS) IncompleteReason() string { return "base layer could not be read" }
func (partialFS) LanguageGap() string      { return "" }

// ImageSource serves the scripted images by digest (imagevuln.ImageSource).
type ImageSource struct{}

// Open returns the image's filesystem.
func (ImageSource) Open(_ context.Context, _, digest string) (fs.FS, func(), error) {
	for _, img := range Images() {
		if img.Digest == digest {
			return img.FS, func() {}, nil
		}
	}
	return nil, nil, fmt.Errorf("estate: no scripted image %s", digest)
}
