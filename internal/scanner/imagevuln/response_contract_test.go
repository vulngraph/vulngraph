package imagevuln

import (
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

type auditReadFailureFS struct {
	fs.FS
	path string
}

func (f auditReadFailureFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err == nil && name == f.path {
		return auditReadFailureFile{file}, nil
	}
	return file, err
}

type auditReadFailureFile struct{ fs.File }

func (f auditReadFailureFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func TestResponseContractManifestReadFailureMustDegradeScan(t *testing.T) {
	for _, format := range []struct {
		name, path, release, first, second string
		language                           bool
	}{
		{"dpkg", "var/lib/dpkg/status", "ID=debian\nVERSION_ID=13\n", "Package: first\nVersion: 1.0\nStatus: install ok installed\n\n", "Package: missed\nVersion: 2.0\nStatus: install ok installed\n", false},
		{"apk", "lib/apk/db/installed", "ID=alpine\nVERSION_ID=3.23.0\n", "P:first\nV:1.0\n\n", "P:missed\nV:2.0\n", false},
		{"python", "requirements.txt", "", "first==1.0\n", "missed==2.0\n", true},
	} {
		for _, mode := range []string{"complete", "read_error", "line_limit"} {
			t.Run(format.name+"/"+mode, func(t *testing.T) {
				data := format.first + format.second
				switch mode {
				case "line_limit":
					data = format.first + "#" + strings.Repeat("x", 1<<20) + "\n" + format.second
				case "read_error":
					data = format.first
				}
				files := fstest.MapFS{format.path: {Data: []byte(data)}}
				if format.release != "" {
					files["etc/os-release"] = &fstest.MapFile{Data: []byte(format.release)}
				}
				var root fs.FS = files
				if mode == "read_error" {
					root = auditReadFailureFS{FS: files, path: format.path}
				}
				result, err := New(fixtureSource{root}, &fakeVulns{}).ScanImage(t.Context(), "sha256:fixture", "fixture:latest")
				if mode == "complete" {
					require.NoError(t, err)
					require.Len(t, result.Assets, 2)
					require.Empty(t, result.OSCVEGap)
					require.Empty(t, result.LanguageGap)
					return
				}
				gap := result.OSCVEGap
				if format.language {
					gap = result.LanguageGap
				}
				require.True(t, err != nil || gap != "", "reading a prefix is not a complete package inventory")
			})
		}
	}
}
