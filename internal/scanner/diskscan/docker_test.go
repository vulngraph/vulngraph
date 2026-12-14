package diskscan

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

func TestParseDockerRepositories(t *testing.T) {
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	tests := []struct {
		name    string
		in      string
		want    []ContainerImage
		gapPart string
	}{
		{name: "unexpected index schema is unmeasured", in: `{"Images":[]}`, gapPart: "could not be parsed"},
		{name: "empty index is measured", in: `{"Repositories":{}}`},
		{name: "non-hex digest is not a pullable identity", in: `{"Repositories":{"app":{"app@sha256:` + strings.Repeat("z", 64) + `":"id"}}}`, gapPart: "no registry digest"},
		{
			name: "pulled image keeps its tag and digest",
			in:   `{"Repositories":{"nginx":{"nginx:1.25":"sha256:id1","nginx@` + d1 + `":"sha256:id1"}}}`,
			want: []ContainerImage{{Ref: "docker.io/library/nginx:1.25", Digest: d1}},
		},
		{
			name: "digest-only pull falls back to the name",
			in:   `{"Repositories":{"redis":{"redis@` + d2 + `":"sha256:id2"}}}`,
			want: []ContainerImage{{Ref: "docker.io/library/redis", Digest: d2}},
		},
		{
			name:    "locally built image is a gap, not clean",
			in:      `{"Repositories":{"app":{"app:dev":"sha256:id3"}}}`,
			gapPart: "1 images have no registry digest",
		},
		{
			name:    "pulled and local together",
			in:      `{"Repositories":{"nginx":{"nginx:1":"sha256:id1","nginx@` + d1 + `":"sha256:id1"},"app":{"app:dev":"sha256:id3"}}}`,
			want:    []ContainerImage{{Ref: "docker.io/library/nginx:1", Digest: d1}},
			gapPart: "no registry digest",
		},
		{
			name:    "malformed digest is ignored",
			in:      `{"Repositories":{"x":{"x@sha256:short":"sha256:id4"}}}`,
			gapPart: "no registry digest",
		},
		{name: "invalid json is a gap", in: `{`, gapPart: "could not be parsed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, gap := parseDockerRepositories([]byte(tc.in))
			assert.Equal(t, tc.want, got)
			if tc.gapPart == "" {
				assert.Empty(t, gap)
			} else {
				assert.Contains(t, gap, tc.gapPart)
			}
		})
	}
}

func TestParseDockerRepositories_CapsImages(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"Repositories":{"r":{`)
	for i := range maxDockerImages + 5 {
		if i > 0 {
			b.WriteString(",")
		}
		d := "sha256:" + strings.Repeat("0", 56) + hex8(i)
		b.WriteString(`"r@` + d + `":"sha256:id` + hex8(i) + `"`)
	}
	b.WriteString(`}}}`)
	got, gap := parseDockerRepositories([]byte(b.String()))
	assert.Len(t, got, maxDockerImages)
	assert.Contains(t, gap, "the rest were not kept")
}

func hex8(i int) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 8)
	for j := 7; j >= 0; j-- {
		out[j] = digits[i&15]
		i >>= 4
	}
	return string(out)
}

// The engine's image list is read although the walk skips var/lib/docker, and a
// disk with no Docker state reports neither images nor a gap.
func TestScanDisk_ContentsListsDockerImages(t *testing.T) {
	d1 := "sha256:" + strings.Repeat("c", 64)
	e := debianRoot(t)
	e.WriteFile("var/lib/docker/image/overlay2/repositories.json",
		[]byte(`{"Repositories":{"nginx":{"nginx:1.25":"sha256:id1","nginx@`+d1+`":"sha256:id1"}}}`))
	res := scanWithContents(t, e.Bytes(), contentscan.New(contentscan.Limits{}, nil))
	require.NotNil(t, res.Contents)
	assert.Equal(t, []ContainerImage{{Ref: "docker.io/library/nginx:1.25", Digest: d1}}, res.Contents.Images)
	assert.Empty(t, res.Contents.ImageGap)

	none := scanWithContents(t, debianRoot(t).Bytes(), contentscan.New(contentscan.Limits{}, nil))
	require.NotNil(t, none.Contents)
	assert.Empty(t, none.Contents.Images)
	assert.Empty(t, none.Contents.ImageGap)
}

func TestQualifyDockerRef(t *testing.T) {
	for in, want := range map[string]string{
		"nginx:1.25":                  "docker.io/library/nginx:1.25",
		"acme/api:3":                  "docker.io/acme/api:3",
		"ghcr.io/acme/api:3":          "ghcr.io/acme/api:3",
		"localhost:5000/img":          "localhost:5000/img",
		"reg.example.com:8443/a/b:v1": "reg.example.com:8443/a/b:v1",
	} {
		assert.Equal(t, want, qualifyDockerRef(in), in)
	}
}

func BenchmarkDockerImageInventory(b *testing.B) {
	for _, n := range []int{10, 500, 501} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			var s strings.Builder
			s.WriteString(`{"Repositories":{"repo":{`)
			for i := range n {
				if i != 0 {
					s.WriteByte(',')
				}
				s.WriteString(`"repo@sha256:` + strings.Repeat("0", 56) + hex8(i) + `":"id` + hex8(i) + `"`)
			}
			s.WriteString(`}}}`)
			data := []byte(s.String())
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				images, gap := parseDockerRepositories(data)
				if len(images) != min(n, maxDockerImages) || (gap != "") != (n > maxDockerImages) {
					b.Fatal("unexpected inventory or gap")
				}
			}
		})
	}
}
